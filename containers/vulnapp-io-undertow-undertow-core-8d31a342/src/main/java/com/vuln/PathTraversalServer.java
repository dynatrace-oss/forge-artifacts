package com.vuln;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.PathHandler;
import io.undertow.server.handlers.resource.FileResourceManager;
import io.undertow.server.handlers.resource.ResourceHandler;
import io.undertow.util.Headers;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Vulnerable HTTP server demonstrating CVE-2024-1459
 * Path traversal vulnerability in Undertow request path handling
 */
public class PathTraversalServer {
    private static final int PORT = 8080;
    private static final String HOST = "0.0.0.0";
    private static File webRoot;
    private static File secretDir;

    public static void main(String[] args) {
        System.out.println("[*] Starting Undertow HTTP server on " + HOST + ":" + PORT);
        System.out.println("[*] Undertow version: " + getUndertowVersion());
        System.out.println("[VULN] CVE-2024-1459: Path traversal vulnerability");
        System.out.println("[VULN] Improper path normalization allows directory traversal");

        try {
            setupFileStructure();
        } catch (IOException e) {
            System.err.println("[ERROR] Failed to setup file structure: " + e.getMessage());
            System.exit(1);
        }

        // Create resource handler for static files (vulnerable to path traversal)
        ResourceHandler resourceHandler = new ResourceHandler(
            new FileResourceManager(webRoot, 1024)
        );
        resourceHandler.setDirectoryListingEnabled(false);

        // Create path handler
        PathHandler pathHandler = new PathHandler()
            .addExactPath("/", new HealthHandler())
            .addExactPath("/api/health", new HealthHandler())
            .addPrefixPath("/files", resourceHandler)
            .addPrefixPath("/vulnerable", new VulnerableFileHandler());

        Undertow server = Undertow.builder()
                .addHttpListener(PORT, HOST)
                .setHandler(pathHandler)
                .build();

        server.start();

        System.out.println("[*] HTTP server started successfully");
        System.out.println("[*] Web root: " + webRoot.getAbsolutePath());
        System.out.println("[*] Secret directory: " + secretDir.getAbsolutePath());
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/ (health)");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/files/public.txt");
        System.out.println("    - http://localhost:" + PORT + "/vulnerable?file=public.txt");
        System.out.println("[INFO] Try path traversal: /vulnerable?file=../secret/secret.txt");
    }

    private static void setupFileStructure() throws IOException {
        // Create temporary directory structure
        Path tempDir = Files.createTempDirectory("undertow_vuln_");
        webRoot = tempDir.toFile();
        
        // Create public file in web root
        Path publicFile = tempDir.resolve("public.txt");
        Files.write(publicFile, "This is a public file.".getBytes(StandardCharsets.UTF_8));
        
        // Create secret directory OUTSIDE web root
        secretDir = tempDir.getParent().resolve("secret").toFile();
        secretDir.mkdirs();
        
        Path secretFile = secretDir.toPath().resolve("secret.txt");
        Files.write(secretFile, "THIS IS A SECRET FILE - SHOULD NOT BE ACCESSIBLE!".getBytes(StandardCharsets.UTF_8));
        
        Path configFile = secretDir.toPath().resolve("config.properties");
        Files.write(configFile, "db.password=SuperSecretPassword123\napi.key=sk-abc123xyz".getBytes(StandardCharsets.UTF_8));
        
        System.out.println("[*] File structure created:");
        System.out.println("    Public: " + publicFile.toAbsolutePath());
        System.out.println("    Secret: " + secretFile.toAbsolutePath());
        System.out.println("    Config: " + configFile.toAbsolutePath());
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
            String response = "{\n" +
                "  \"status\": \"healthy\",\n" +
                "  \"service\": \"Undertow HTTP Server\",\n" +
                "  \"vulnerability\": \"CVE-2024-1459\",\n" +
                "  \"cwe\": \"CWE-24\"\n" +
                "}";
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }
    }

    static class VulnerableFileHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            // VULNERABILITY: No proper path normalization/validation
            // Attacker can use ../ sequences to traverse directories
            
            String filename = exchange.getQueryParameters().get("file").getFirst();
            if (filename == null || filename.isEmpty()) {
                exchange.setStatusCode(400);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                exchange.getResponseSender().send("Missing 'file' parameter", StandardCharsets.UTF_8);
                return;
            }
            
            System.out.println("[REQUEST] Requested file: " + filename);
            
            // VULNERABILITY: Construct path without proper validation
            // In vulnerable Undertow versions, path normalization is insufficient
            Path requestedPath = Paths.get(webRoot.getAbsolutePath(), filename).normalize();
            File requestedFile = requestedPath.toFile();
            
            System.out.println("[DEBUG] Resolved path: " + requestedFile.getAbsolutePath());
            System.out.println("[DEBUG] Web root: " + webRoot.getAbsolutePath());
            System.out.println("[DEBUG] Starts with web root: " + requestedFile.getAbsolutePath().startsWith(webRoot.getAbsolutePath()));
            
            if (!requestedFile.exists()) {
                exchange.setStatusCode(404);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                exchange.getResponseSender().send("File not found", StandardCharsets.UTF_8);
                return;
            }
            
            if (!requestedFile.isFile()) {
                exchange.setStatusCode(400);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                exchange.getResponseSender().send("Not a file", StandardCharsets.UTF_8);
                return;
            }
            
            // Read and return file contents
            byte[] contents = Files.readAllBytes(requestedPath);
            
            // Log potential security breach
            if (!requestedFile.getAbsolutePath().startsWith(webRoot.getAbsolutePath())) {
                System.out.println("[VULN] PATH TRAVERSAL DETECTED!");
                System.out.println("[VULN] Accessed file outside web root: " + requestedFile.getAbsolutePath());
            }
            
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
            exchange.getResponseHeaders().put(io.undertow.util.HttpString.tryFromString("X-File-Path"), requestedFile.getAbsolutePath());
            exchange.getResponseSender().send(new String(contents, StandardCharsets.UTF_8));
        }
    }
}
