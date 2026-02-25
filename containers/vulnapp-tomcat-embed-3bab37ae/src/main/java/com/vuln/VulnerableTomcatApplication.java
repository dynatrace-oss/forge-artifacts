package com.vuln;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.BufferedReader;
import java.io.File;

/**
 * Tomcat application demonstrating CVE-2020-1935
 * HTTP Request Smuggling via invalid Transfer-Encoding header parsing
 *
 * The vulnerable parseTokenList method silently ignores invalid tokens
 * in Transfer-Encoding headers, allowing ambiguous interpretation.
 */
public class VulnerableTomcatApplication {

    public static void main(String[] args) throws Exception {
        System.out.println("[VULN] Starting Tomcat HTTP Request Smuggling Demo");
        System.out.println("[VULN] Package: tomcat-embed-core 9.0.30");
        System.out.println("[VULN] CVE-2020-1935: HTTP Request Smuggling via invalid TE header");
        System.out.println("[VULN] Vulnerability: parseTokenList silently skips invalid tokens");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(8080);

        File baseDir = new File(System.getProperty("java.io.tmpdir"), "tomcat-" + System.currentTimeMillis());
        baseDir.mkdirs();
        tomcat.setBaseDir(baseDir.getAbsolutePath());

        Connector connector = tomcat.getConnector();
        connector.setProperty("connectionTimeout", "20000");
        connector.setProperty("maxKeepAliveRequests", "100");
        connector.setProperty("keepAliveTimeout", "60000");

        Context ctx = tomcat.addContext("", baseDir.getAbsolutePath());

        // Health servlet
        Tomcat.addServlet(ctx, "health", new HealthServlet());
        ctx.addServletMappingDecoded("/", "health");
        ctx.addServletMappingDecoded("/api/health", "health");

        // Echo servlet - reflects request details for smuggling detection
        Tomcat.addServlet(ctx, "echo", new EchoServlet());
        ctx.addServletMappingDecoded("/echo", "echo");
        ctx.addServletMappingDecoded("/echo/*", "echo");

        // Admin endpoint - target for smuggled requests
        Tomcat.addServlet(ctx, "admin", new AdminServlet());
        ctx.addServletMappingDecoded("/admin", "admin");
        ctx.addServletMappingDecoded("/admin/*", "admin");

        tomcat.start();

        System.out.println("[VULN] Tomcat started on port 8080");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   GET  /api/health - API health");
        System.out.println("[VULN]   POST /echo - Echo request details");
        System.out.println("[VULN]   GET  /admin - Admin endpoint");
        System.out.println("[VULN]");
        System.out.println("[VULN] CVE-2020-1935 Trigger:");
        System.out.println("[VULN]   Send requests with invalid Transfer-Encoding headers");
        System.out.println("[VULN]   e.g., 'Transfer-Encoding: chunked, INVALID'");
        System.out.println("[VULN]   Tomcat will parse 'chunked' and silently ignore 'INVALID'");

        tomcat.getServer().await();
    }

    static class HealthServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            resp.getWriter().write("{\"status\":\"healthy\",\"cve\":\"CVE-2020-1935\",\"package\":\"tomcat-embed-core:9.0.30\",\"vulnerable\":true,\"vulnerability\":\"HTTP Request Smuggling via invalid Transfer-Encoding\"}");
        }
    }

    static class EchoServlet extends HttpServlet {
        private int requestCount = 0;

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            requestCount++;
            String method = req.getMethod();
            String uri = req.getRequestURI();
            String queryString = req.getQueryString();
            String transferEncoding = req.getHeader("Transfer-Encoding");
            String contentLength = req.getHeader("Content-Length");
            String protocol = req.getProtocol();

            System.out.println("[VULN] Echo #" + requestCount + ": " + method + " " + uri + " - TE: " + transferEncoding + ", CL: " + contentLength);

            // Read body if present
            StringBuilder body = new StringBuilder();
            try {
                BufferedReader reader = req.getReader();
                String line;
                while ((line = reader.readLine()) != null) {
                    body.append(line).append("\n");
                }
            } catch (Exception e) {
                body.append("[error reading body: ").append(e.getMessage()).append("]");
            }

            resp.setContentType("application/json");
            String bodyStr = body.toString().trim().replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
            resp.getWriter().write("{\"request_number\":" + requestCount + ",\"method\":\"" + method + "\",\"uri\":\"" + uri + "\",\"query\":\"" + (queryString != null ? queryString : "") + "\",\"protocol\":\"" + protocol + "\",\"transfer_encoding\":\"" + transferEncoding + "\",\"content_length\":\"" + contentLength + "\",\"body\":\"" + bodyStr + "\"}");
        }
    }

    static class AdminServlet extends HttpServlet {
        private int accessCount = 0;

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            accessCount++;
            String method = req.getMethod();
            System.out.println("[VULN] ADMIN ACCESS #" + accessCount + ": " + method + " " + req.getRequestURI());
            System.out.println("[VULN] WARNING: Admin endpoint accessed - potential smuggled request!");

            resp.setContentType("application/json");
            resp.getWriter().write("{\"admin_access\":true,\"access_count\":" + accessCount + ",\"method\":\"" + method + "\",\"uri\":\"" + req.getRequestURI() + "\",\"warning\":\"Admin endpoint accessed - this could be a smuggled request\"}");
        }
    }
}
