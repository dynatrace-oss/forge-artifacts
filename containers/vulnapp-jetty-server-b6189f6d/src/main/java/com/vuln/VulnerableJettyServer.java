package com.vuln;

import com.google.gson.Gson;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

public class VulnerableJettyServer {

    private static final Gson gson = new Gson();
    private static final AtomicLong requestCounter = new AtomicLong(0);

    public static void main(String[] args) throws Exception {
        Server server = new Server();

        HttpConfiguration httpConfig = new HttpConfiguration();
        httpConfig.setResponseHeaderSize(512);
        httpConfig.setRequestHeaderSize(8192);
        httpConfig.setOutputBufferSize(32768);

        ServerConnector connector = new ServerConnector(server, new HttpConnectionFactory(httpConfig));
        connector.setPort(8080);
        server.addConnector(connector);

        ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
        context.setContextPath("/");

        context.addServlet(new ServletHolder(new HealthServlet()), "/api/health");
        context.addServlet(new ServletHolder(new LargeHeaderServlet()), "/api/large-headers");
        context.addServlet(new ServletHolder(new SecretServlet()), "/api/secret");
        context.addServlet(new ServletHolder(new InfoServlet()), "/api/info");

        server.setHandler(context);
        server.start();
        System.out.println("Jetty server started on port 8080 with responseHeaderSize=512");
        System.out.println("Jetty version: " + Server.getVersion());
        server.join();
    }

    public static class HealthServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            Map<String, Object> health = new HashMap<>();
            health.put("status", "UP");
            health.put("app", "jetty-bytebuffer-demo");
            health.put("jetty_version", Server.getVersion());
            health.put("responseHeaderSize", 512);
            resp.getWriter().write(gson.toJson(health));
        }
    }

    public static class LargeHeaderServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            long reqId = requestCounter.incrementAndGet();
            // Add many headers to exceed 512-byte responseHeaderSize limit
            // This triggers the exception in HttpConnection that causes double-release
            for (int i = 0; i < 20; i++) {
                resp.setHeader("X-Large-Header-" + i,
                    "value-" + UUID.randomUUID().toString() + "-padding-data-" + reqId);
            }
            resp.setContentType("application/json");
            Map<String, Object> result = new HashMap<>();
            result.put("status", "headers_set");
            result.put("request_id", reqId);
            resp.getWriter().write(gson.toJson(result));
        }
    }

    public static class SecretServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            long reqId = requestCounter.incrementAndGet();
            String clientId = req.getParameter("client");
            if (clientId == null) clientId = "unknown";

            // Set a unique secret for each client - if leaked to another client, vuln is proven
            String secret = "SECRET-" + clientId + "-" + UUID.randomUUID().toString();
            resp.setHeader("X-Client-Secret", secret);
            resp.setHeader("X-Request-Id", String.valueOf(reqId));
            resp.setContentType("application/json");

            Map<String, Object> result = new HashMap<>();
            result.put("client", clientId);
            result.put("secret", secret);
            result.put("request_id", reqId);
            resp.getWriter().write(gson.toJson(result));
        }
    }

    public static class InfoServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            Map<String, Object> info = new HashMap<>();
            info.put("jetty_version", Server.getVersion());
            info.put("response_header_size", 512);
            info.put("request_count", requestCounter.get());
            info.put("vulnerability", "CVE-2019-17638");
            info.put("description", "ByteBuffer double release on 431 error leads to response data leakage");
            resp.getWriter().write(gson.toJson(info));
        }
    }
}
