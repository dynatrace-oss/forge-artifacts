package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.http2.Http2Protocol;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class VulnerableTomcatH2Application {
    private static final int PORT = 8080;

    public static void main(String[] args) throws LifecycleException, IOException {
        Path tempDir = Paths.get("/tmp/tomcat-h2-dos");
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        System.out.println("[*] Starting vulnerable Tomcat HTTP/2 server on port " + PORT);
        System.out.println("[*] CVE-2019-0199: HTTP/2 thread exhaustion DoS");
        System.out.println("[*] Tomcat version: " + org.apache.catalina.util.ServerInfo.getServerNumber());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[VULN] Accepts excessive SETTINGS frames + allows streams open without read/write");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create connector with HTTP/2 upgrade support (H2C - cleartext)
        Connector connector = new Connector("org.apache.coyote.http11.Http11NioProtocol");
        connector.setPort(PORT);

        // Enable HTTP/2 upgrade protocol
        Http2Protocol http2Protocol = new Http2Protocol();
        // Default settings allow excessive streams and SETTINGS frames
        connector.addUpgradeProtocol(http2Protocol);

        // Only use setConnector (not addConnector) to avoid double-init
        tomcat.setConnector(connector);

        Context ctx = tomcat.addContext("", webappDir.toString());

        // Blocking I/O servlet - thread blocks waiting for request body
        Wrapper blockingServlet = ctx.createWrapper();
        blockingServlet.setName("blocking");
        blockingServlet.setServletClass(BlockingIOServlet.class.getName());
        blockingServlet.setLoadOnStartup(1);
        ctx.addChild(blockingServlet);
        ctx.addServletMappingDecoded("/api/upload", "blocking");

        // Health check servlet
        Wrapper healthServlet = ctx.createWrapper();
        healthServlet.setName("health");
        healthServlet.setServletClass(HealthServlet.class.getName());
        healthServlet.setLoadOnStartup(2);
        ctx.addChild(healthServlet);
        ctx.addServletMappingDecoded("/api/health", "health");

        // Thread info servlet
        Wrapper threadServlet = ctx.createWrapper();
        threadServlet.setName("threads");
        threadServlet.setServletClass(ThreadInfoServlet.class.getName());
        threadServlet.setLoadOnStartup(3);
        ctx.addChild(threadServlet);
        ctx.addServletMappingDecoded("/api/threads", "threads");

        tomcat.start();

        System.out.println("[*] Tomcat started with HTTP/2 (H2C) support");
        System.out.println("[*] Endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/api/upload (blocking I/O)");
        System.out.println("    - http://localhost:" + PORT + "/api/threads (thread monitor)");
        System.out.println("[VULN] Open HTTP/2 streams without sending data to exhaust threads");

        tomcat.getServer().await();
    }
}
