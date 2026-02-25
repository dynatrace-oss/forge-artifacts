package com.vuln;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http2.Http2Protocol;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.File;

/**
 * Tomcat application demonstrating CVE-2020-13934
 * h2c (HTTP/2 cleartext) upgrade memory leak
 *
 * Vulnerability: When an h2c direct connection is made, the HTTP/1.1 processor
 * is not released back to the pool after upgrade to HTTP/2. Repeated h2c
 * upgrades will exhaust memory causing OutOfMemoryException.
 */
public class VulnerableTomcatApplication {

    public static void main(String[] args) throws Exception {
        System.out.println("[VULN] Starting Tomcat h2c DoS Demo");
        System.out.println("[VULN] Package: tomcat-embed-core 9.0.36");
        System.out.println("[VULN] CVE-2020-13934: h2c Upgrade Memory Leak");
        System.out.println("[VULN] Vulnerability: HTTP/1.1 processor not released after h2c upgrade");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(8080);

        // Create base directory
        File baseDir = new File(System.getProperty("java.io.tmpdir"), "tomcat-" + System.currentTimeMillis());
        baseDir.mkdirs();
        tomcat.setBaseDir(baseDir.getAbsolutePath());

        // Get connector and configure HTTP/2 upgrade
        Connector connector = tomcat.getConnector();
        connector.setProperty("connectionTimeout", "20000");

        // VULNERABLE CONFIGURATION: Enable h2c (HTTP/2 cleartext) upgrade
        // Each upgrade leaks one HTTP/1.1 processor
        Http2Protocol http2Protocol = new Http2Protocol();
        connector.addUpgradeProtocol(http2Protocol);

        System.out.println("[VULN] HTTP/2 (h2c) upgrade protocol enabled");

        // Create context
        Context ctx = tomcat.addContext("", baseDir.getAbsolutePath());

        // Add servlets
        Tomcat.addServlet(ctx, "health", new HealthServlet());
        ctx.addServletMappingDecoded("/", "health");
        ctx.addServletMappingDecoded("/api/health", "health");

        Tomcat.addServlet(ctx, "vuln", new VulnerableServlet());
        ctx.addServletMappingDecoded("/vulnerable", "vuln");
        ctx.addServletMappingDecoded("/vulnerable/*", "vuln");

        // Start Tomcat
        tomcat.start();

        System.out.println("[VULN] Tomcat started on port 8080");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET / - Health check");
        System.out.println("[VULN]   GET /api/health - API health");
        System.out.println("[VULN]   GET /vulnerable - Vulnerable endpoint");
        System.out.println("[VULN] ");
        System.out.println("[VULN] To trigger CVE-2020-13934:");
        System.out.println("[VULN]   Send HTTP/1.1 requests with h2c upgrade");
        System.out.println("[VULN]   Each upgrade leaks HTTP/1.1 processor");
        System.out.println("[VULN]   Repeated requests cause OutOfMemoryError");

        tomcat.getServer().await();
    }

    static class HealthServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            Runtime runtime = Runtime.getRuntime();
            long usedMem = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024;
            long maxMem = runtime.maxMemory() / 1024 / 1024;
            long freeMem = runtime.freeMemory() / 1024 / 1024;
            resp.getWriter().write("{\"status\":\"healthy\",\"cve\":\"CVE-2020-13934\"," +
                "\"usedMemoryMB\":" + usedMem + ",\"maxMemoryMB\":" + maxMem +
                ",\"freeMemoryMB\":" + freeMem + ",\"h2cEnabled\":true}");
        }
    }

    static class VulnerableServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            resp.setContentType("application/json");
            String protocol = req.getProtocol();
            String upgrade = req.getHeader("Upgrade");
            String http2Settings = req.getHeader("HTTP2-Settings");

            System.out.println("[VULN] Request: Protocol=" + protocol +
                ", Upgrade=" + upgrade + ", HTTP2-Settings=" + (http2Settings != null ? "present" : "null"));

            Runtime runtime = Runtime.getRuntime();
            long usedMem = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024;

            resp.getWriter().write("{\"protocol\":\"" + protocol + "\"," +
                "\"upgradeHeader\":\"" + upgrade + "\"," +
                "\"http2SettingsPresent\":" + (http2Settings != null) + "," +
                "\"usedMemoryMB\":" + usedMem + "}");
        }
    }
}
