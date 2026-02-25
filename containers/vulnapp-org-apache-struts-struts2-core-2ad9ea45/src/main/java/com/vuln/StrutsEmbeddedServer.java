package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import java.io.File;

public class StrutsEmbeddedServer {

    public static void main(String[] args) throws LifecycleException {
        System.out.println("=== Starting Struts 2 Embedded Server ===");
        System.out.println("CVE: CVE-2024-53677 (GHSA-43mq-6xmg-29vm)");
        System.out.println("Vulnerability: File Upload Path Traversal (S2-067)");
        System.out.println("Package: org.apache.struts:struts2-core:6.3.0");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(8080);
        tomcat.getConnector();

        // Create webapp directory structure
        File webappDir = new File("src/main/webapp");
        if (!webappDir.exists()) {
            webappDir = new File(".");
        }

        // Add webapp context
        Context context = tomcat.addWebapp("", webappDir.getAbsolutePath());

        // Enable file uploads directory
        File uploadsDir = new File(webappDir, "uploads");
        if (!uploadsDir.exists()) {
            uploadsDir.mkdirs();
        }

        System.out.println("Webapp directory: " + webappDir.getAbsolutePath());
        System.out.println("Uploads directory: " + uploadsDir.getAbsolutePath());
        System.out.println("Starting server on port 8080...");
        System.out.println("Endpoints:");
        System.out.println("  - POST /vulnerable.action (file upload)");
        System.out.println("  - GET  /health.action (health check)");

        tomcat.start();
        System.out.println("Server started successfully!");
        tomcat.getServer().await();
    }
}
