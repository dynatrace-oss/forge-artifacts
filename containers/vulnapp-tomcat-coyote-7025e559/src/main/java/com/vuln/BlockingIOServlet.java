package com.vuln;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;

/**
 * Servlet that uses blocking I/O to read request body.
 * CVE-2019-0199: When HTTP/2 client opens stream but doesn't send body,
 * server thread blocks at InputStream.read() indefinitely.
 * This triggers: OutputBuffer.realWriteBytes, Stream$StreamInputBuffer.doRead,
 * StreamProcessor.process, Stream.reserveWindowSize
 */
public class BlockingIOServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        System.out.println("[BLOCKING-IO] Thread " + Thread.currentThread().getName() +
            " starting to read request body (blocking)");

        // This is the vulnerability trigger: blocking read on HTTP/2 stream
        // If client doesn't send body data, this thread blocks forever
        // Exercises: Stream$StreamInputBuffer.doRead(), Stream.reserveWindowSize()
        InputStream is = req.getInputStream();
        byte[] buf = new byte[4096];
        int totalBytes = 0;
        int bytesRead;
        while ((bytesRead = is.read(buf)) != -1) {
            totalBytes += bytesRead;
        }

        System.out.println("[BLOCKING-IO] Thread " + Thread.currentThread().getName() +
            " finished reading " + totalBytes + " bytes");

        resp.setContentType("application/json");
        resp.setStatus(HttpServletResponse.SC_OK);
        PrintWriter out = resp.getWriter();
        out.println("{\"status\":\"ok\",\"bytes_read\":" + totalBytes + "}");
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("application/json");
        PrintWriter out = resp.getWriter();
        out.println("{\"endpoint\":\"/api/upload\",\"method\":\"POST\",\"description\":\"Blocking I/O endpoint for CVE-2019-0199\"}");
    }
}
