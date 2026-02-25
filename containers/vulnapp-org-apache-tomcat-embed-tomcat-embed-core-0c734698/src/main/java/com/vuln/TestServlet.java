package com.vuln;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Enumeration;

public class TestServlet extends HttpServlet {
    
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        handleRequest(req, resp);
    }
    
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        handleRequest(req, resp);
    }
    
    private void handleRequest(HttpServletRequest req, HttpServletResponse resp)
            throws IOException {
        
        // Count headers (this will trigger the vulnerability when excessive headers are sent)
        int headerCount = 0;
        Enumeration<String> headerNames = req.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            headerNames.nextElement();
            headerCount++;
        }
        
        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);

        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"status\": \"ok\",");
        out.println("  \"protocol\": \"" + req.getProtocol() + "\",");
        out.println("  \"header_count\": " + headerCount + ",");
        out.println("  \"vulnerability\": \"CVE-2024-34750\",");
        out.println("  \"message\": \"Endpoint processes headers - excessive headers cause DoS\"");
        out.println("}");
    }
}
