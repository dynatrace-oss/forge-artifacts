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
    private static final String TEMP_DIR = "/tmp/tomcat-http2-headers-vuln-test";

    public static void main(String[] args) throws LifecycleException, IOException {
        // Create temporary directory structure
        Path tempDir = Paths.get(TEMP_DIR);
        Path webappDir = tempDir.resolve("webapp");
        Files.createDirectories(webappDir);

        System.out.println("[*] Starting vulnerable Tomcat HTTP/2 server on port " + PORT);
        System.out.println("[*] Document root: " + webappDir.toAbsolutePath());
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        System.out.println("[*] Tomcat version: 9.0.80 (Vulnerable to CVE-2024-24549)");
        System.out.println("[VULN] HTTP/2 header limit bypass DoS vulnerability present");

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(PORT);
        tomcat.setBaseDir(tempDir.toString());

        // Create HTTP/2 connector
        Connector connector = new Connector("org.apache.coyote.http11.Http11NioProtocol");
        connector.setPort(PORT);
        
        // VULNERABILITY: Enable HTTP/2 support
        // CVE-2024-24549: Stream not reset until all headers processed
        // This allows requests exceeding header limits to consume resources
        Http2Protocol http2Protocol = new Http2Protocol();
        
        // Configure header limits (vulnerability bypasses these)
        http2Protocol.setMaxHeaderCount(100);  // Default limit
        http2Protocol.setMaxHeaderSize(8192);   // 8KB default
        
        connector.addUpgradeProtocol(http2Protocol);

        tomcat.setConnector(connector);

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
        System.out.println("    - http://localhost:" + PORT + "/test (accepts headers)");
        System.out.println("[VULN] Sending excessive HTTP/2 headers will bypass limits and cause DoS");
        System.out.println("[VULN] Streams not reset until all headers processed");

        tomcat.getServer().await();
    }
}
