package com.vuln;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Enumeration;

public class VulnerableServlet extends HttpServlet {
    
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        
        // Read user data from request
        String username = req.getParameter("username");
        String sessionId = req.getParameter("session_id");
        String sensitiveData = req.getParameter("data");
        
        // Simulate processing that might trigger object recycling
        try {
            Thread.sleep(10); // Small delay to increase chance of concurrent request processing
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        
        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);

        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"status\": \"processed\",");
        out.println("  \"username\": \"" + (username != null ? username : "unknown") + "\",");
        out.println("  \"session_id\": \"" + (sessionId != null ? sessionId : "none") + "\",");
        out.println("  \"data\": \"" + (sensitiveData != null ? sensitiveData : "none") + "\",");
        out.println("  \"protocol\": \"" + req.getProtocol() + "\",");
        out.println("  \"vulnerability\": \"CVE-2024-52317\"");
        out.println("}");
    }
    
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("text/html");
        resp.setStatus(HttpServletResponse.SC_OK);

        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Vulnerable Endpoint (CVE-2024-52317)</h1>");
        out.println("<p>POST user data to this endpoint using HTTP/2</p>");
        out.println("<p>Protocol: " + req.getProtocol() + "</p>");
        out.println("</body></html>");
    }
}
