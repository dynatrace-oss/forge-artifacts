package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class VulnerableTomcatApplication {
    private static final int PORT = 8080;
    private static final String TEMP_DIR = "/tmp/tomcat-partial-put";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Path uploadDir = webappDir.resolve("uploads");
        Path sessionsDir = webappDir.resolve("sessions");

        Files.createDirectories(uploadDir);
        Files.createDirectories(sessionsDir);

        // Create a sample public file
        Path publicFile = webappDir.resolve("public.txt");
        Files.writeString(publicFile, "This is a public file\n");

        // Create a sample sensitive file
        Path configFile = webappDir.resolve("config.properties");
        Files.writeString(configFile, "database.password=secret123\napi.key=sk-12345\n");

        System.out.println("[*] Starting vulnerable Tomcat server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Upload directory: " + uploadDir.toAbsolutePath());
        System.out.println("[*] Sessions directory: " + sessionsDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create context
        Context ctx = tomcat.addContext("", webappDir.toString());

        // VULNERABILITY: Configure DefaultServlet with write enabled (readonly=false)
        // and partial PUT enabled (allowPartialPut=true)
        Wrapper defaultServlet = ctx.createWrapper();
        defaultServlet.setName("default");
        defaultServlet.setServletClass("org.apache.catalina.servlets.DefaultServlet");
        defaultServlet.addInitParameter("readonly", "false");  // VULNERABLE: write enabled
        defaultServlet.addInitParameter("allowPartialPut", "true");  // VULNERABLE: partial PUT enabled
        defaultServlet.addInitParameter("listings", "true");
        defaultServlet.addInitParameter("debug", "1");
        defaultServlet.setLoadOnStartup(1);
        ctx.addChild(defaultServlet);
        ctx.addServletMappingDecoded("/", "default");

        // VULNERABILITY: Enable file-based session persistence
        // This creates the session persistence path for RCE
        org.apache.catalina.session.StandardManager sessionManager =
            new org.apache.catalina.session.StandardManager();
        sessionManager.setPathname(sessionsDir.resolve("SESSIONS.ser").toString());
        ctx.setManager(sessionManager);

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
        System.out.println("    - http://localhost:" + PORT + "/uploads/ (PUT allowed)");
        System.out.println("[VULN] Default servlet write operations enabled - readonly=false");
        System.out.println("[VULN] Partial PUT enabled - allowPartialPut=true");
        System.out.println("[VULN] File-based session persistence enabled");
        System.out.println("[VULN] Path equivalence with internal dots allows arbitrary file write");
        System.out.println("[VULN] Temporary file based on user filename with path separator replaced by dot");

        tomcat.getServer().await();
    }
}
