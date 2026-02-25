package com.vuln;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.Cookie;
import io.undertow.server.handlers.CookieImpl;
import io.undertow.util.Headers;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Vulnerable HTTP server demonstrating CVE-2023-4639
 * Cookie parsing vulnerability allowing HttpOnly bypass and cookie spoofing
 */
public class CookieVulnerableServer {
    private static final int PORT = 8080;
    private static final String HOST = "0.0.0.0";

    public static void main(String[] args) {
        System.out.println("[*] Starting Undertow HTTP server on " + HOST + ":" + PORT);
        System.out.println("[*] Undertow version: " + getUndertowVersion());
        System.out.println("[VULN] CVE-2023-4639: Cookie parsing vulnerability");
        System.out.println("[VULN] Improper handling of cookie value delimiters");
        System.out.println("[VULN] Allows HttpOnly cookie exfiltration and spoofing");

        Undertow server = Undertow.builder()
                .addHttpListener(PORT, HOST)
                .setHandler(new CookieHandler())
                .build();

        server.start();

        System.out.println("[*] HTTP server started successfully");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/ (health)");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/vulnerable (cookie parser)");
        System.out.println("    - http://localhost:" + PORT + "/set-cookie (set HttpOnly cookie)");
        System.out.println("[INFO] Send malformed cookies to exploit parsing vulnerability");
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

    static class CookieHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            String path = exchange.getRequestPath();

            if (path.equals("/") || path.equals("/api/health")) {
                handleHealth(exchange);
            } else if (path.equals("/set-cookie")) {
                handleSetCookie(exchange);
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
            String response = "{\n" +
                "  \"status\": \"healthy\",\n" +
                "  \"service\": \"Undertow HTTP Server\",\n" +
                "  \"vulnerability\": \"CVE-2023-4639\",\n" +
                "  \"cwe\": \"CWE-444\"\n" +
                "}";
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }

        private void handleSetCookie(HttpServerExchange exchange) {
            // Set HttpOnly cookie that should be protected
            Cookie secureCookie = new CookieImpl("session", "SECRET_SESSION_ID_12345");
            secureCookie.setHttpOnly(true);
            secureCookie.setSecure(false); // Allow HTTP for testing
            secureCookie.setPath("/");
            exchange.setResponseCookie(secureCookie);

            // Set another cookie for testing
            Cookie userCookie = new CookieImpl("user", "normal_user");
            userCookie.setPath("/");
            exchange.setResponseCookie(userCookie);

            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
            exchange.getResponseSender().send("Cookies set: session (HttpOnly), user", StandardCharsets.UTF_8);
        }

        private void handleVulnerable(HttpServerExchange exchange) {
            // VULNERABILITY: Parse cookies from request
            // In vulnerable versions, malformed cookie values with special delimiters
            // can bypass HttpOnly protection or inject additional cookies

            Map<String, Cookie> cookies = exchange.getRequestCookies();
            StringBuilder response = new StringBuilder();
            response.append("Parsed Cookies:\n\n");

            if (cookies.isEmpty()) {
                response.append("No cookies found in request.\n");
                response.append("\nTo test vulnerability:\n");
                response.append("1. Visit /set-cookie to set HttpOnly cookie\n");
                response.append("2. Send crafted Cookie header with special delimiters\n");
                response.append("3. Example: Cookie: user=admin; session=hijacked\n");
                response.append("4. In vulnerable versions, delimiter handling allows spoofing\n");
            } else {
                for (Map.Entry<String, Cookie> entry : cookies.entrySet()) {
                    Cookie cookie = entry.getValue();
                    response.append(String.format("  %s = %s\n", cookie.getName(), cookie.getValue()));
                }

                // Check if session cookie was received (should be HttpOnly)
                if (cookies.containsKey("session")) {
                    response.append("\n[VULN] Session cookie parsed from request!\n");
                    response.append("[VULN] HttpOnly protection may have been bypassed\n");
                }
            }

            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
            exchange.getResponseSender().send(response.toString(), StandardCharsets.UTF_8);
        }
    }
}
