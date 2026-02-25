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

public class VulnerableTomcatApplication {
    private static final int PORT = 8080;
    private static final String TEMP_DIR = "/tmp/tomcat-http2-dos-vuln-test";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create temporary directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        System.out.println("[*] Starting vulnerable Tomcat HTTP/2 server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[*] Tomcat version: 9.0.85 (Vulnerable to CVE-2024-34750)");
        System.out.println("[VULN] HTTP/2 excessive headers DoS vulnerability present");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // VULNERABILITY: Enable HTTP/2 support
        // The vulnerability is in HTTP/2 stream handling with excessive headers
        Connector connector = tomcat.getConnector();
        Http2Protocol http2Protocol = new Http2Protocol();
        connector.addUpgradeProtocol(http2Protocol);

        // Create context
        Context ctx = tomcat.addContext("", webappDir.toString());

        // Add test servlet that can receive headers
        Wrapper testServlet = ctx.createWrapper();
        testServlet.setName("test");
        testServlet.setServletClass(TestServlet.class.getName());
        testServlet.setLoadOnStartup(1);
        ctx.addChild(testServlet);
        ctx.addServletMappingDecoded("/test", "test");

        // Add health check servlet
        Wrapper healthServlet = ctx.createWrapper();
        healthServlet.setName("health");
        healthServlet.setServletClass(HealthServlet.class.getName());
        healthServlet.setLoadOnStartup(2);
        ctx.addChild(healthServlet);
        ctx.addServletMappingDecoded("/api/health", "health");

        tomcat.start();

        System.out.println("[*] Tomcat started successfully with HTTP/2 support");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/test (accepts excessive headers)");
        System.out.println("[VULN] Sending excessive HTTP/2 headers will cause DoS via stream miscounting");

        tomcat.getServer().await();
    }
}
