package com.vuln;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.realm.RealmBase;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

import java.io.File;
import java.security.Principal;
import java.util.Arrays;

/**
 * Embedded Tomcat server for CVE-2018-1304 testing.
 * Uses Tomcat 9.0.4 where findSecurityConstraints fails to match
 * empty string URL pattern "" against context root URI "/".
 */
public class TomcatServer {

    /**
     * Simple realm that validates a single admin user.
     * Extends RealmBase so findSecurityConstraints() is invoked.
     */
    static class SimpleRealm extends RealmBase {
        @Override
        protected String getPassword(String username) {
            if ("admin".equals(username)) return "secret123";
            return null;
        }

        @Override
        protected Principal getPrincipal(String username) {
            if ("admin".equals(username)) {
                return new GenericPrincipal(username, "secret123",
                    Arrays.asList("admin"));
            }
            return null;
        }
    }

    public static void main(String[] args) throws Exception {
        Tomcat tomcat = new Tomcat();
        tomcat.setPort(8080);
        tomcat.getConnector(); // Force connector creation

        // Create temp directory for Tomcat
        File baseDir = new File(System.getProperty("java.io.tmpdir"), "tomcat-base");
        baseDir.mkdirs();
        tomcat.setBaseDir(baseDir.getAbsolutePath());

        // Create web app context at root
        String docBase = new File(System.getProperty("java.io.tmpdir"), "tomcat-docbase").getAbsolutePath();
        new File(docBase).mkdirs();
        Context ctx = tomcat.addContext("", docBase);

        // Set custom realm that extends RealmBase (where the vulnerability lives)
        SimpleRealm realm = new SimpleRealm();
        ctx.setRealm(realm);

        // CRITICAL: Manually add BasicAuthenticator valve.
        // addContext() does NOT auto-add authentication valves (unlike addWebapp()).
        ctx.getPipeline().addValve(new BasicAuthenticator());

        // Register servlets
        Tomcat.addServlet(ctx, "healthServlet", new HealthServlet());
        ctx.addServletMappingDecoded("/api/health", "healthServlet");

        Tomcat.addServlet(ctx, "rootServlet", new ProtectedRootServlet());
        ctx.addServletMappingDecoded("", "rootServlet");

        Tomcat.addServlet(ctx, "protectedServlet", new ProtectedPathServlet());
        ctx.addServletMappingDecoded("/admin/secret", "protectedServlet");

        Tomcat.addServlet(ctx, "infoServlet", new InfoServlet());
        ctx.addServletMappingDecoded("/api/info", "infoServlet");

        // Security constraint for context root using empty URL pattern ""
        // CVE-2018-1304: This constraint is IGNORED on vulnerable Tomcat
        SecurityConstraint rootConstraint = new SecurityConstraint();
        SecurityCollection rootCollection = new SecurityCollection();
        rootCollection.addPattern("");  // Empty string = context root per Servlet Spec 12.2
        rootConstraint.addCollection(rootCollection);
        rootConstraint.addAuthRole("admin");
        rootConstraint.setAuthConstraint(true);
        ctx.addConstraint(rootConstraint);

        // Security constraint for /admin/* (this one works correctly)
        SecurityConstraint adminConstraint = new SecurityConstraint();
        SecurityCollection adminCollection = new SecurityCollection();
        adminCollection.addPattern("/admin/*");
        adminConstraint.addCollection(adminCollection);
        adminConstraint.addAuthRole("admin");
        adminConstraint.setAuthConstraint(true);
        ctx.addConstraint(adminConstraint);

        // Configure BASIC authentication
        LoginConfig loginConfig = new LoginConfig();
        loginConfig.setAuthMethod("BASIC");
        loginConfig.setRealmName("CVE-2018-1304 Test Realm");
        ctx.setLoginConfig(loginConfig);

        ctx.addSecurityRole("admin");

        tomcat.start();
        System.out.println("Tomcat started on port 8080");
        System.out.println("Tomcat version: 9.0.4 (VULNERABLE to CVE-2018-1304)");
        System.out.println("Vulnerability: RealmBase.findSecurityConstraints() ignores empty URL pattern");
        System.out.println("Security constraints configured:");
        System.out.println("  - URL pattern '' (empty) -> requires 'admin' role (VULNERABLE - ignored!)");
        System.out.println("  - URL pattern '/admin/*' -> requires 'admin' role (works correctly)");
        tomcat.getServer().await();
    }
}
