package com.vuln;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;

public class HealthServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);
        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"status\": \"healthy\",");
        out.println("  \"vulnerability\": \"CVE-2019-0199\",");
        out.println("  \"package\": \"org.apache.tomcat:tomcat-coyote 9.0.14\",");
        out.println("  \"java_version\": \"" + System.getProperty("java.version") + "\",");
        out.println("  \"protocol\": \"" + req.getProtocol() + "\"");
        out.println("}");
    }
}
