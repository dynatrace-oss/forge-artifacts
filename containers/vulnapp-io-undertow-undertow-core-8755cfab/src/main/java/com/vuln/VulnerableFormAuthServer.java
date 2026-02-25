package com.vuln;

import io.undertow.Undertow;
import io.undertow.security.api.AuthenticationMechanism;
import io.undertow.security.api.AuthenticationMode;
import io.undertow.security.handlers.AuthenticationCallHandler;
import io.undertow.security.handlers.AuthenticationConstraintHandler;
import io.undertow.security.handlers.AuthenticationMechanismsHandler;
import io.undertow.security.handlers.SecurityInitialHandler;
import io.undertow.security.idm.Account;
import io.undertow.security.idm.Credential;
import io.undertow.security.idm.IdentityManager;
import io.undertow.security.idm.PasswordCredential;
import io.undertow.security.impl.FormAuthenticationMechanism;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.PathHandler;
import io.undertow.server.session.InMemorySessionManager;
import io.undertow.server.session.SessionAttachmentHandler;
import io.undertow.server.session.SessionCookieConfig;
import io.undertow.util.Headers;

import java.security.Principal;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Vulnerable Undertow server demonstrating CVE-2023-1973
 * FormAuthenticationMechanism DoS via memory exhaustion
 */
public class VulnerableFormAuthServer {

    private static final int PORT = 8080;
    private static final String LOGIN_PAGE = "/login";
    private static final String ERROR_PAGE = "/error";

    public static void main(String[] args) {
        System.out.println("Starting Undertow server with vulnerable FormAuthenticationMechanism...");
        System.out.println("Vulnerable to CVE-2023-1973: FormAuthentication DoS");
        System.out.println("Version: undertow-core 2.3.0.Final");
        System.out.println("Port: " + PORT);

        // Create protected resource handler
        PathHandler protectedHandler = new PathHandler()
            .addExactPath("/vulnerable", new VulnerableHandler());

        // Setup form authentication (VULNERABLE configuration) only for /vulnerable
        HttpHandler securityHandler = setupFormAuthentication(protectedHandler);

        // Create main path handler with public and protected endpoints
        PathHandler mainHandler = new PathHandler()
            .addExactPath("/", new HealthHandler())
            .addExactPath("/api/health", new HealthHandler())
            .addExactPath(LOGIN_PAGE, new LoginPageHandler())
            .addExactPath(ERROR_PAGE, new ErrorPageHandler())
            .addPrefixPath("/vulnerable", securityHandler);

        // Create and start Undertow server
        Undertow server = Undertow.builder()
            .addHttpListener(PORT, "0.0.0.0")
            .setHandler(mainHandler)
            .build();

        server.start();
        System.out.println("Server started successfully on http://0.0.0.0:" + PORT);
        System.out.println("Endpoints:");
        System.out.println("  GET  /              - Health check (public)");
        System.out.println("  GET  /api/health    - Health check (public)");
        System.out.println("  GET  /vulnerable    - Protected resource (triggers authentication)");
        System.out.println("  POST /j_security_check - Form authentication endpoint (VULNERABLE)");
        System.out.println("  GET  " + LOGIN_PAGE + "         - Login page");
    }

    /**
     * Setup form authentication with vulnerable FormAuthenticationMechanism
     * CVE-2023-1973: Malicious crafted requests can trigger OutOfMemory
     */
    private static HttpHandler setupFormAuthentication(HttpHandler next) {
        // Simple identity manager for authentication
        IdentityManager identityManager = new SimpleIdentityManager();

        // Session manager
        InMemorySessionManager sessionManager = new InMemorySessionManager("SessionManager");
        SessionCookieConfig sessionConfig = new SessionCookieConfig();

        // VULNERABLE: FormAuthenticationMechanism without proper input validation
        // Allows crafted requests to exhaust memory
        FormAuthenticationMechanism formAuth = new FormAuthenticationMechanism(
            "form-auth",
            LOGIN_PAGE,
            ERROR_PAGE,
            "/j_security_check"  // Standard form auth endpoint
        );

        List<AuthenticationMechanism> mechanisms = Collections.singletonList(formAuth);

        // Build security handler chain
        HttpHandler handler = new AuthenticationCallHandler(next);
        handler = new AuthenticationConstraintHandler(handler);
        handler = new AuthenticationMechanismsHandler(handler, mechanisms);
        handler = new SecurityInitialHandler(AuthenticationMode.PRO_ACTIVE, identityManager, handler);
        handler = new SessionAttachmentHandler(handler, sessionManager, sessionConfig);

        return handler;
    }

    /**
     * Health check handler (public, no authentication)
     */
    static class HealthHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
            exchange.getResponseSender().send("OK - Undertow FormAuth Server (CVE-2023-1973 vulnerable)");
        }
    }

    /**
     * Vulnerable handler protected by form authentication
     * CVE-2023-1973: Crafted authentication requests can trigger DoS
     */
    static class VulnerableHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");

            // This endpoint requires authentication
            // Malicious requests to authentication mechanism can trigger memory exhaustion
            String response = "{\"status\":\"authenticated\",\"message\":\"Access granted\",\"vulnerability\":\"CVE-2023-1973\"}";
            exchange.getResponseSender().send(response);
        }
    }

    /**
     * Login page handler
     */
    static class LoginPageHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/html");
            String html = "<html><body>" +
                "<h2>Login</h2>" +
                "<form method=\"POST\" action=\"/j_security_check\">" +
                "Username: <input type=\"text\" name=\"j_username\"/><br/>" +
                "Password: <input type=\"password\" name=\"j_password\"/><br/>" +
                "<input type=\"submit\" value=\"Login\"/>" +
                "</form></body></html>";
            exchange.getResponseSender().send(html);
        }
    }

    /**
     * Error page handler
     */
    static class ErrorPageHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/html");
            exchange.getResponseSender().send("<html><body><h2>Authentication Failed</h2></body></html>");
        }
    }

    /**
     * Simple identity manager for testing
     */
    static class SimpleIdentityManager implements IdentityManager {
        @Override
        public Account verify(Account account) {
            return account;
        }

        @Override
        public Account verify(String id, Credential credential) {
            if (credential instanceof PasswordCredential) {
                char[] password = ((PasswordCredential) credential).getPassword();
                if ("admin".equals(id) && "password".equals(new String(password))) {
                    return new SimpleAccount(id);
                }
            }
            return null;
        }

        @Override
        public Account verify(Credential credential) {
            return null;
        }
    }

    /**
     * Simple account implementation
     */
    static class SimpleAccount implements Account {
        private final String name;

        public SimpleAccount(String name) {
            this.name = name;
        }

        @Override
        public Principal getPrincipal() {
            return () -> name;
        }

        @Override
        public Set<String> getRoles() {
            return Collections.singleton("user");
        }
    }
}
