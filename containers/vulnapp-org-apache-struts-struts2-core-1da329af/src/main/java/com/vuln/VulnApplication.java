package com.vuln;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;

/**
 * Health check servlet for container status verification
 */
@WebServlet(name = "HealthServlet", urlPatterns = {"/", "/health", "/api/health"})
public class VulnApplication extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");

        PrintWriter out = response.getWriter();
        out.print("{\"status\":\"UP\",\"service\":\"struts-memory-exhaustion\",\"cve\":\"CVE-2023-34396\"}");
        out.flush();
    }
}
