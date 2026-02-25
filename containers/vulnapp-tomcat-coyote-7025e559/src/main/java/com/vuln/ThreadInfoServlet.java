package com.vuln;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.management.ThreadMXBean;

public class ThreadInfoServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        ThreadMXBean threadMXBean = ManagementFactory.getThreadMXBean();
        ThreadInfo[] threadInfos = threadMXBean.dumpAllThreads(false, false);

        int totalThreads = threadInfos.length;
        int blockedThreads = 0;
        int waitingThreads = 0;
        int httpThreads = 0;
        int blockedHttpThreads = 0;

        StringBuilder httpThreadDetails = new StringBuilder();

        for (ThreadInfo ti : threadInfos) {
            String name = ti.getThreadName();
            if (name.contains("http-nio") || name.contains("exec") || name.contains("Http2")) {
                httpThreads++;
                if (ti.getThreadState() == Thread.State.WAITING ||
                    ti.getThreadState() == Thread.State.TIMED_WAITING) {
                    waitingThreads++;
                    if (name.contains("exec")) blockedHttpThreads++;
                }
                if (ti.getThreadState() == Thread.State.BLOCKED) {
                    blockedThreads++;
                    blockedHttpThreads++;
                }
                httpThreadDetails.append("{\"name\":\"").append(name)
                    .append("\",\"state\":\"").append(ti.getThreadState())
                    .append("\"},");
            }
        }

        resp.setContentType("application/json");
        PrintWriter out = resp.getWriter();
        out.println("{");
        out.println("  \"total_threads\": " + totalThreads + ",");
        out.println("  \"http_threads\": " + httpThreads + ",");
        out.println("  \"blocked_http_threads\": " + blockedHttpThreads + ",");
        out.println("  \"blocked_threads\": " + blockedThreads + ",");
        out.println("  \"waiting_threads\": " + waitingThreads + ",");
        String details = httpThreadDetails.toString();
        if (details.endsWith(",")) details = details.substring(0, details.length() - 1);
        out.println("  \"http_thread_details\": [" + details + "]");
        out.println("}");
    }
}
