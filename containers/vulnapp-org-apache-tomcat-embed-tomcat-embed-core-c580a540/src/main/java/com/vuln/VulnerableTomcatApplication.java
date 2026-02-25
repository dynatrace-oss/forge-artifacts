package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.WebResourceRoot;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.webresources.DirResourceSet;
import org.apache.catalina.webresources.StandardRoot;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class VulnerableTomcatApplication {
    private static final int PORT = 8080;
    private static final String TEMP_DIR = "/tmp/tomcat-security-bypass";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Path adminDir = tempDir.resolve("admin-resources");
        Path secretDir = adminDir.resolve("secret");

        Files.createDirectories(webappDir);
        Files.createDirectories(secretDir);

        // Create public content
        Path publicFile = webappDir.resolve("public.txt");
        Files.writeString(publicFile, "This is public content\n");

        // Create admin/secret content that should be protected
        Path secretFile = secretDir.resolve("admin-config.txt");
        Files.writeString(secretFile, "SECRET: Admin password is admin123\nAPI Key: sk-secret-key-12345\n");

        Path credFile = adminDir.resolve("credentials.txt");
        Files.writeString(credFile, "Database Password: db_pass_2025\n");

        System.out.println("[*] Starting vulnerable Tomcat server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Admin resources: " + adminDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create context
        Context ctx = tomcat.addContext("", webappDir.toString());

        // VULNERABILITY: Mount admin resources as PreResources at non-root path
        // This creates alternate access paths that bypass security constraints
        WebResourceRoot resources = new StandardRoot(ctx);

        // Mount admin directory as PreResources at /admin path (non-root)
        // This is the vulnerable configuration - mounted at non-root
        resources.addPreResources(
            new DirResourceSet(resources, "/admin", adminDir.toString(), "/")
        );

        ctx.setResources(resources);

        // Add security constraint for /admin/* path
        // This constraint can be bypassed due to alternate path access
        org.apache.tomcat.util.descriptor.web.SecurityConstraint securityConstraint =
            new org.apache.tomcat.util.descriptor.web.SecurityConstraint();
        securityConstraint.setDisplayName("Admin Area Security");
        securityConstraint.addAuthRole("admin");

        org.apache.tomcat.util.descriptor.web.SecurityCollection collection =
            new org.apache.tomcat.util.descriptor.web.SecurityCollection();
        collection.addPattern("/admin/*");
        collection.addPattern("/admin/secret/*");
        securityConstraint.addCollection(collection);

        ctx.addConstraint(securityConstraint);

        // Add login config
        org.apache.tomcat.util.descriptor.web.LoginConfig loginConfig =
            new org.apache.tomcat.util.descriptor.web.LoginConfig();
        loginConfig.setAuthMethod("BASIC");
        loginConfig.setRealmName("Admin Realm");
        ctx.setLoginConfig(loginConfig);

        // Add servlets
        Wrapper defaultServlet = ctx.createWrapper();
        defaultServlet.setName("default");
        defaultServlet.setServletClass("org.apache.catalina.servlets.DefaultServlet");
        defaultServlet.addInitParameter("listings", "true");
        defaultServlet.addInitParameter("readonly", "true");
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
        System.out.println("    - http://localhost:" + PORT + "/public.txt (accessible)");
        System.out.println("    - http://localhost:" + PORT + "/admin/credentials.txt (should be protected)");
        System.out.println("    - http://localhost:" + PORT + "/admin/secret/admin-config.txt (should be protected)");
        System.out.println("[VULN] PreResources mounted at non-root /admin - alternate path bypass possible");
        System.out.println("[VULN] Try accessing admin resources via alternate paths to bypass security");

        tomcat.getServer().await();
    }
}
