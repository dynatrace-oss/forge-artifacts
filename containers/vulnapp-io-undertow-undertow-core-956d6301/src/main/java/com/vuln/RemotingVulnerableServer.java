package com.vuln;

import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.PathHandler;
import io.undertow.util.Headers;
import org.xnio.Options;
import java.nio.charset.StandardCharsets;

/**
 * Vulnerable Undertow server demonstrating CVE-2024-1635
 * Remoting protocol connection leak through WriteTimeoutStreamSinkConduit
 */
public class RemotingVulnerableServer {
    private static final int PORT = 8080;
    private static final String HOST = "0.0.0.0";

    public static void main(String[] args) {
        System.out.println("[*] Starting Undertow server with remoting protocol support");
        System.out.println("[*] Port: " + PORT);
        System.out.println("[*] Undertow version: " + getUndertowVersion());
        System.out.println("[VULN] CVE-2024-1635: Remoting protocol connection leak");
        System.out.println("[VULN] WriteTimeoutStreamSinkConduit fails to close during HTTP upgrade");

        PathHandler pathHandler = new PathHandler()
            .addExactPath("/", new HealthHandler())
            .addExactPath("/api/health", new HealthHandler())
            .addExactPath("/vulnerable", new VulnerableHandler())
            // Remoting protocol endpoint - supports HTTP upgrade to wildfly-http-client
            // This is where the vulnerability manifests
            .addPrefixPath("/wildfly-services", new RemotingHandler());

        Undertow server = Undertow.builder()
                .addHttpListener(PORT, HOST)
                // Enable HTTP upgrade for remoting protocol
                .setServerOption(UndertowOptions.ENABLE_HTTP2, false)
                // VULNERABILITY: In versions < 2.2.31.Final, when connections close
                // during upgrade to remoting protocol, WriteTimeoutStreamSinkConduit
                // doesn't receive close notification, causing timeout task leaks
                .setServerOption(UndertowOptions.ALWAYS_SET_DATE, true)
                .setServerOption(Options.WORKER_IO_THREADS, 4)
                .setServerOption(Options.WORKER_TASK_CORE_THREADS, 8)
                .setHandler(pathHandler)
                .build();

        server.start();

        System.out.println("[*] Server started successfully");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/ (health)");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/vulnerable");
        System.out.println("    - http://localhost:" + PORT + "/wildfly-services/* (remoting endpoint)");
        System.out.println("[INFO] Repeatedly open/close remoting connections to trigger leak");
        System.out.println("[INFO] Use HTTP Upgrade header to switch to wildfly-http-client protocol");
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

    static class HealthHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
            String response = String.format(
                "{\n" +
                "  \"status\": \"healthy\",\n" +
                "  \"service\": \"Undertow Remoting Server\",\n" +
                "  \"vulnerability\": \"CVE-2024-1635\",\n" +
                "  \"cwe\": \"CWE-400\",\n" +
                "  \"protocol\": \"%s\",\n" +
                "  \"remoting_enabled\": true\n" +
                "}",
                exchange.getProtocol().toString()
            );
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }
    }

    static class VulnerableHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

            String response =
                "Vulnerable Remoting Protocol Endpoint\n" +
                "\n" +
                "VULNERABILITY: CVE-2024-1635\n" +
                "Component: WriteTimeoutStreamSinkConduit\n" +
                "Mechanism: Connection leak during HTTP upgrade to remoting\n" +
                "\n" +
                "In Undertow < 2.2.31.Final, when a wildfly-http-client remoting\n" +
                "connection closes during the connection opening procedure (HTTP upgrade),\n" +
                "the WriteTimeoutStreamSinkConduit fails to receive close notification.\n" +
                "\n" +
                "This causes timeout tasks to leak through the XNIO WorkerThread\n" +
                "dependency tree, accumulating over time and exhausting:\n" +
                "  - Memory\n" +
                "  - File handles\n" +
                "  - Thread pool resources\n" +
                "\n" +
                "To exploit: Repeatedly establish HTTP connections and attempt\n" +
                "HTTP upgrade to wildfly-http-client protocol, then close the\n" +
                "connection mid-upgrade.";

            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }
    }

    static class RemotingHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            // VULNERABILITY: This endpoint handles HTTP upgrade to remoting protocol
            // In vulnerable versions, if connection closes during upgrade,
            // WriteTimeoutStreamSinkConduit leaks timeout tasks

            String upgradeHeader = exchange.getRequestHeaders().getFirst("Upgrade");

            System.out.println("[REMOTING] Request to remoting endpoint");
            System.out.println("[REMOTING] Upgrade header: " + upgradeHeader);
            System.out.println("[REMOTING] Path: " + exchange.getRequestPath());

            if (upgradeHeader != null && upgradeHeader.contains("jboss-remoting")) {
                // This would normally trigger the HTTP upgrade to remoting protocol
                // where the vulnerability occurs
                System.out.println("[VULN] Remoting protocol upgrade detected - potential leak point");

                exchange.setStatusCode(101); // Switching Protocols
                exchange.getResponseHeaders().put(Headers.UPGRADE, "jboss-remoting");
                exchange.getResponseHeaders().put(Headers.CONNECTION, "Upgrade");
            } else {
                // Normal HTTP response
                exchange.setStatusCode(200);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                String response = "Remoting endpoint - send 'Upgrade: jboss-remoting' header to trigger protocol upgrade";
                exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
            }
        }
    }
}
