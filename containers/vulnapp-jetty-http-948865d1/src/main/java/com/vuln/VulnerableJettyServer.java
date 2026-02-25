package com.vuln;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CVE-2017-7656 - Jetty HTTP/0.9 Request Smuggling
 *
 * Vulnerability: HttpParser.quickStart() accepts HTTP/0.9 version string
 * in HTTP/1-style request lines. When behind a proxy, this enables
 * cache poisoning via response splitting.
 *
 * Vulnerable version: Jetty 9.4.10.v20180503
 * Fixed in: 9.4.11.v20180605
 */
public class VulnerableJettyServer {

    private static final Gson gson = new GsonBuilder().setPrettyPrinting().create();

    public static void main(String[] args) throws Exception {
        Server server = new Server();

        ServerConnector connector = new ServerConnector(server);
        connector.setPort(8080);
        server.addConnector(connector);

        ServletContextHandler context = new ServletContextHandler(ServletContextHandler.NO_SESSIONS);
        context.setContextPath("/");
        server.setHandler(context);

        context.addServlet(new ServletHolder(new IndexServlet()), "/");
        context.addServlet(new ServletHolder(new HealthServlet()), "/api/health");
        context.addServlet(new ServletHolder(new InfoServlet()), "/api/info");
        context.addServlet(new ServletHolder(new ContentServlet()), "/content/*");

        System.out.println("=== CVE-2017-7656 Vulnerable Jetty Server ===");
        System.out.println("Jetty version: 9.4.10.v20180503 (vulnerable)");
        System.out.println("Vulnerability: HttpParser accepts HTTP/0.9 version");
        System.out.println("Starting on port 8080...");

        server.start();
        System.out.println("Server started successfully");
        server.join();
    }

    static class IndexServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("text/html");
            resp.setStatus(HttpServletResponse.SC_OK);
            resp.getWriter().write("<html><body>"
                + "<h1>CVE-2017-7656 - Jetty HTTP/0.9 Smuggling</h1>"
                + "<p>Jetty 9.4.10.v20180503 - HttpParser accepts HTTP/0.9</p>"
                + "<p>Protocol: " + req.getProtocol() + "</p>"
                + "</body></html>");
        }
    }

    static class HealthServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            resp.setStatus(HttpServletResponse.SC_OK);
            Map<String, Object> health = new LinkedHashMap<>();
            health.put("status", "UP");
            health.put("cve", "CVE-2017-7656");
            health.put("jetty_version", "9.4.10.v20180503");
            resp.getWriter().write(gson.toJson(health));
        }
    }

    static class InfoServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            resp.setStatus(HttpServletResponse.SC_OK);
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("server", "Jetty");
            info.put("version", "9.4.10.v20180503");
            info.put("vulnerability", "HTTP/0.9 request line accepted in HTTP/1.x parser");
            info.put("cwe", "CWE-444");
            info.put("protocol", req.getProtocol());
            resp.getWriter().write(gson.toJson(info));
        }
    }

    static class ContentServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("text/plain");
            resp.setStatus(HttpServletResponse.SC_OK);
            String path = req.getPathInfo();
            resp.getWriter().write("Content served for path: " + (path != null ? path : "/") + "\n");
            resp.getWriter().write("Protocol: " + req.getProtocol() + "\n");
            resp.getWriter().write("This content could be used for cache poisoning if served via HTTP/0.9\n");
        }
    }
}
