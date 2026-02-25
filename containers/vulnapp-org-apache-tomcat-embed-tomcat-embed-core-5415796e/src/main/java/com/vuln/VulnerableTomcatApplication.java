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
    private static final String TEMP_DIR = "/tmp/tomcat-http2-vuln-test";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create temporary directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        System.out.println("[*] Starting vulnerable Tomcat HTTP/2 server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[*] Tomcat version: 9.0.93 (Vulnerable to CVE-2024-52317)");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // VULNERABILITY: Enable HTTP/2 support via upgrade protocol
        // The vulnerability is in HTTP/2 request/response object recycling
        Connector connector = tomcat.getConnector();
        connector.addUpgradeProtocol(new Http2Protocol());

        // Create context
        Context ctx = tomcat.addContext("", webappDir.toString());

        // Add vulnerable servlet that handles user data
        Wrapper vulnServlet = ctx.createWrapper();
        vulnServlet.setName("vulnerable");
        vulnServlet.setServletClass(VulnerableServlet.class.getName());
        vulnServlet.setLoadOnStartup(1);
        ctx.addChild(vulnServlet);
        ctx.addServletMappingDecoded("/vulnerable", "vulnerable");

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
        System.out.println("    - http://localhost:" + PORT + "/vulnerable (POST with user data)");
        System.out.println("[VULN] HTTP/2 object recycling vulnerability - request/response mix-up possible");

        tomcat.getServer().await();
    }
}
