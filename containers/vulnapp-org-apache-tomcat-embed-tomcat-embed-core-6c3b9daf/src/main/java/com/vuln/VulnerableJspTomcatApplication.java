package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.jasper.servlet.JspServlet;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class VulnerableJspTomcatApplication {
    private static final int PORT = 8080;
    private static final String TEMP_DIR = "/tmp/tomcat-jsp-vuln";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        // Create a vulnerable JSP file
        Path jspFile = webappDir.resolve("test.jsp");
        Files.writeString(jspFile,
            "<%@ page contentType=\"text/html\" %>\n" +
            "<html><body>\n" +
            "<h1>Vulnerable JSP Test</h1>\n" +
            "<p>Server Time: <%= new java.util.Date() %></p>\n" +
            "<p>Request URI: <%= request.getRequestURI() %></p>\n" +
            "</body></html>\n");

        System.out.println("[*] Starting vulnerable Tomcat server with JSP support on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[*] OS: " + System.getProperty("os.name"));

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create context using addContext (not addWebapp) to avoid auto-adding default servlet
        Context ctx = tomcat.addContext("", webappDir.toString());

        // VULNERABILITY: Configure DefaultServlet with write enabled
        Wrapper defaultServlet = ctx.createWrapper();
        defaultServlet.setName("default");
        defaultServlet.setServletClass(DefaultServlet.class.getName());
        defaultServlet.addInitParameter("readonly", "false");  // VULNERABLE: write enabled
        defaultServlet.addInitParameter("listings", "true");
        defaultServlet.addInitParameter("debug", "1");
        defaultServlet.setLoadOnStartup(1);
        ctx.addChild(defaultServlet);
        ctx.addServletMappingDecoded("/", "default");

        // Configure JSP servlet (vulnerable to TOCTOU during compilation)
        Wrapper jspServlet = ctx.createWrapper();
        jspServlet.setName("jsp");
        jspServlet.setServletClass(JspServlet.class.getName());
        jspServlet.addInitParameter("fork", "false");
        jspServlet.addInitParameter("development", "true");
        jspServlet.setLoadOnStartup(3);
        ctx.addChild(jspServlet);
        ctx.addServletMappingDecoded("*.jsp", "jsp");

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
        System.out.println("    - http://localhost:" + PORT + "/test.jsp (JSP compilation)");
        System.out.println("[VULN] JSP compilation with write-enabled servlet - TOCTOU RCE possible");

        tomcat.getServer().await();
    }
}
