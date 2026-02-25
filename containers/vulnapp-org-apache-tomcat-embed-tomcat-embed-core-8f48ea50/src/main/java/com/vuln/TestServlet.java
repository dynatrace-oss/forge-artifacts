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
        
        // Count headers - triggers vulnerability when excessive headers sent
        int headerCount = 0;
        long startTime = System.currentTimeMillis();
        
        Enumeration<String> headerNames = req.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String name = headerNames.nextElement();
            String value = req.getHeader(name);
            headerCount++;
            
            // Log excessive headers
            if (headerCount > 100) {
                System.out.println("[VULN] Processing header #" + headerCount + ": " + name);
            }
        }
        
        long processingTime = System.currentTimeMillis() - startTime;
        
        if (headerCount > 100) {
            System.out.println("[VULN] Processed " + headerCount + " headers (exceeds limit)");
            System.out.println("[VULN] Processing time: " + processingTime + "ms");
            System.out.println("[VULN] CVE-2024-24549: Stream should have been reset before processing all headers");
        }
        
        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);

        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"status\": \"ok\",");
        out.println("  \"protocol\": \"" + req.getProtocol() + "\",");
        out.println("  \"header_count\": " + headerCount + ",");
        out.println("  \"processing_time_ms\": " + processingTime + ",");
        out.println("  \"vulnerability\": \"CVE-2024-24549\",");
        out.println("  \"message\": \"Header limit bypass vulnerability - stream not reset until all headers processed\"");
        out.println("}");
    }
}
