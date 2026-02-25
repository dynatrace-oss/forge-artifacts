package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.http2.Http2Protocol;

import javax.servlet.http.*;
import java.io.*;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;

/**
 * CVE-2020-13934: Tomcat H2C Direct Connection Processor Leak
 *
 * Vulnerability: AbstractProtocol$ConnectionHandler.process() does not call
 * release(processor) before creating the HTTP/2 upgrade processor during
 * direct h2c connections. Each h2c connection leaks an Http11Processor,
 * leading to OutOfMemoryError after sufficient connections.
 *
 * Fixed in: Tomcat 9.0.37, 8.5.57, 10.0.0-M7
 */
public class VulnerableTomcatH2cApp {

    public static void main(String[] args) throws Exception {
        System.out.println("[VULN] Starting Tomcat H2C DoS Demo");
        System.out.println("[VULN] Package: tomcat-embed-core 9.0.36");
        System.out.println("[VULN] CVE-2020-13934: H2C processor leak DoS");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(8080);

        // Enable H2C (HTTP/2 cleartext) upgrade
        Connector connector = tomcat.getConnector();
        Http2Protocol h2c = new Http2Protocol();
        connector.addUpgradeProtocol(h2c);
        System.out.println("[VULN] H2C upgrade protocol enabled on connector");

        Context ctx = tomcat.addContext("", new File(".").getAbsolutePath());

        // Health endpoint
        Tomcat.addServlet(ctx, "health", new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("application/json");
                resp.getWriter().write("{\"status\":\"healthy\",\"cve\":\"CVE-2020-13934\","
                        + "\"package\":\"tomcat-embed-core:9.0.36\",\"h2c_enabled\":true}");
            }
        });
        ctx.addServletMappingDecoded("/api/health", "health");

        // Memory monitoring endpoint
        Tomcat.addServlet(ctx, "memory", new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                MemoryMXBean memBean = ManagementFactory.getMemoryMXBean();
                long heapUsed = memBean.getHeapMemoryUsage().getUsed();
                long heapMax = memBean.getHeapMemoryUsage().getMax();
                long nonHeapUsed = memBean.getNonHeapMemoryUsage().getUsed();
                Runtime rt = Runtime.getRuntime();
                resp.setContentType("application/json");
                resp.getWriter().write(String.format(
                        "{\"heap_used_mb\":%.2f,\"heap_max_mb\":%.2f,\"non_heap_used_mb\":%.2f,"
                        + "\"free_memory_mb\":%.2f,\"total_memory_mb\":%.2f}",
                        heapUsed / 1048576.0, heapMax / 1048576.0, nonHeapUsed / 1048576.0,
                        rt.freeMemory() / 1048576.0, rt.totalMemory() / 1048576.0));
            }
        });
        ctx.addServletMappingDecoded("/api/memory", "memory");

        // Simple test endpoint
        Tomcat.addServlet(ctx, "test", new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                resp.setContentType("application/json");
                resp.getWriter().write("{\"message\":\"OK\",\"protocol\":\"" + req.getProtocol() + "\"}");
            }
        });
        ctx.addServletMappingDecoded("/test", "test");

        tomcat.start();
        System.out.println("[VULN] Tomcat started on port 8080 with H2C support");
        tomcat.getServer().await();
    }
}
