package com.vuln;

import com.google.gson.Gson;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.DefaultHandler;
import org.eclipse.jetty.server.handler.HandlerList;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.eclipse.jetty.util.resource.PathResource;

import javax.servlet.http.*;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * CVE-2019-10247: Jetty DefaultHandler reveals base resource paths in 404 page.
 *
 * Setup: Multiple servlet contexts with base resources + DefaultHandler at end.
 * When a request doesn't match any context, DefaultHandler generates a 404 page
 * that lists all contexts WITH their fully qualified base resource directory paths
 * (via context.toString() which includes the resource base).
 *
 * Fix: Removed context.toString() output from the 404 HTML in Jetty 9.4.17.
 */
public class VulnerableJettyServer {

    public static void main(String[] args) throws Exception {
        Server server = new Server(8080);

        // Create temp directories to serve as base resources (simulates real deployment)
        Path appBase = Files.createTempDirectory("jetty-app-base-");
        Path adminBase = Files.createTempDirectory("jetty-admin-base-");
        Path docsBase = Files.createTempDirectory("jetty-docs-base-");

        // Create some content in the directories
        Files.write(appBase.resolve("index.html"), "<html><body>App</body></html>".getBytes());
        Files.write(adminBase.resolve("index.html"), "<html><body>Admin</body></html>".getBytes());

        // Context 1: /app with base resource
        ServletContextHandler appContext = new ServletContextHandler(ServletContextHandler.SESSIONS);
        appContext.setContextPath("/app");
        appContext.setBaseResource(new PathResource(appBase));
        appContext.addServlet(new ServletHolder(new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("text/plain");
                resp.getWriter().write("App context OK");
            }
        }), "/*");

        // Context 2: /admin with base resource
        ServletContextHandler adminContext = new ServletContextHandler(ServletContextHandler.SESSIONS);
        adminContext.setContextPath("/admin");
        adminContext.setBaseResource(new PathResource(adminBase));
        adminContext.addServlet(new ServletHolder(new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("text/plain");
                resp.getWriter().write("Admin context OK");
            }
        }), "/*");

        // Context 3: /docs with base resource
        ServletContextHandler docsContext = new ServletContextHandler(ServletContextHandler.SESSIONS);
        docsContext.setContextPath("/docs");
        docsContext.setBaseResource(new PathResource(docsBase));
        docsContext.addServlet(new ServletHolder(new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("text/plain");
                resp.getWriter().write("Docs context OK");
            }
        }), "/*");

        // Health endpoint context
        ServletContextHandler healthContext = new ServletContextHandler();
        healthContext.setContextPath("/api");
        healthContext.addServlet(new ServletHolder(new HttpServlet() {
            private final Gson gson = new Gson();
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("application/json");
                Map<String, Object> health = new HashMap<>();
                health.put("status", "UP");
                health.put("application", "jetty-info-disclosure-demo");
                health.put("jetty_version", Server.getVersion());
                health.put("cve", "CVE-2019-10247");
                health.put("contexts", new String[]{"/app", "/admin", "/docs"});
                health.put("app_base", appBase.toString());
                health.put("admin_base", adminBase.toString());
                health.put("docs_base", docsBase.toString());
                resp.getWriter().write(gson.toJson(health));
            }
        }), "/health");

        // HandlerList with DefaultHandler at the end (default Jetty behavior)
        // DefaultHandler produces the 404 page that leaks paths
        HandlerList handlers = new HandlerList();
        handlers.addHandler(healthContext);
        handlers.addHandler(appContext);
        handlers.addHandler(adminContext);
        handlers.addHandler(docsContext);
        handlers.addHandler(new DefaultHandler());

        server.setHandler(handlers);
        server.start();
        System.out.println("Jetty server started on port 8080");
        System.out.println("Jetty version: " + Server.getVersion());
        System.out.println("Contexts: /app, /admin, /docs, /api");
        System.out.println("App base: " + appBase);
        System.out.println("Admin base: " + adminBase);
        System.out.println("Docs base: " + docsBase);
        server.join();
    }
}
