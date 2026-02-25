package com.vuln;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;

public class HealthServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);

        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"status\": \"healthy\",");
        out.println("  \"service\": \"Tomcat Embed Core HTTP/2 DoS\",");
        out.println("  \"vulnerability\": \"CVE-2024-34750\",");
        out.println("  \"cwe\": \"CWE-400, CWE-755\",");
        out.println("  \"java_version\": \"" + System.getProperty("java.version") + "\",");
        out.println("  \"protocol\": \"" + req.getProtocol() + "\"");
        out.println("}");
    }
}
