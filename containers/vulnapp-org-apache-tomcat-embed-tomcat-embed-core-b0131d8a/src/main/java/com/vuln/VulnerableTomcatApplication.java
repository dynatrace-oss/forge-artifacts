package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.servlets.DefaultServlet;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class VulnerableTomcatApplication {
    private static final int PORT = 8080;
    private static final String TEMP_DIR = "/tmp/tomcat-vuln-test";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create temporary directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        // Create a test file to demonstrate write capability
        Path testFile = webappDir.resolve("test.txt");
        Files.writeString(testFile, "Original content\n");

        System.out.println("[*] Starting vulnerable Tomcat server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[*] OS: " + System.getProperty("os.name"));

        // VULNERABILITY: Enable sun.io.useCanonCaches for Java 8/11
        // This is the problematic setting that enables the TOCTOU race condition
        String javaVersion = System.getProperty("java.version");
        if (javaVersion.startsWith("1.8") || javaVersion.startsWith("11")) {
            System.setProperty("sun.io.useCanonCaches", "true");
            System.out.println("[VULN] sun.io.useCanonCaches=true (VULNERABLE on Java " + javaVersion + ")");
        } else if (javaVersion.startsWith("17")) {
            System.out.println("[INFO] Java 17 detected - sun.io.useCanonCaches defaults to false");
            // Explicitly set to true to create vulnerability for testing
            System.setProperty("sun.io.useCanonCaches", "true");
            System.out.println("[VULN] Forcing sun.io.useCanonCaches=true for testing");
        }

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create context for default servlet
        Context ctx = tomcat.addContext("", webappDir.toString());

        // VULNERABILITY: Configure DefaultServlet with write enabled (readonly=false)
        // This is the critical non-default configuration that enables the vulnerability
        Wrapper defaultServlet = ctx.createWrapper();
        defaultServlet.setName("default");
        defaultServlet.setServletClass(DefaultServlet.class.getName());
        defaultServlet.addInitParameter("readonly", "false");  // VULNERABLE: write enabled
        defaultServlet.addInitParameter("listings", "true");
        defaultServlet.addInitParameter("debug", "1");
        defaultServlet.setLoadOnStartup(1);
        ctx.addChild(defaultServlet);
        ctx.addServletMappingDecoded("/", "default");

        // Add health check servlet
        Wrapper healthServlet = ctx.createWrapper();
        healthServlet.setName("health");
        healthServlet.setServletClass(HealthServlet.class.getName());
        healthServlet.setLoadOnStartup(2);
        ctx.addChild(healthServlet);
        ctx.addServletMappingDecoded("/api/health", "health");

        tomcat.getConnector();
        tomcat.start();

        System.out.println("[*] Tomcat started successfully");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/test.txt (PUT/DELETE allowed)");
        System.out.println("[VULN] Default servlet write operations enabled - TOCTOU race condition possible");

        tomcat.getServer().await();
    }
}
