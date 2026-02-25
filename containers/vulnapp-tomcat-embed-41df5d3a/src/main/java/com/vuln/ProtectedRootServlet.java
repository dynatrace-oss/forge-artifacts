package com.vuln;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Servlet mapped to context root via empty string URL pattern "".
 * Should be protected by security constraint, but CVE-2018-1304
 * causes the constraint to be ignored on Tomcat 9.0.4.
 */
public class ProtectedRootServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        String user = req.getRemoteUser();
        resp.getWriter().write("{" +
            "\"message\":\"You accessed the protected context root!\"," +
            "\"authenticated\":" + (user != null) + "," +
            "\"user\":\"" + (user != null ? user : "anonymous") + "\"," +
            "\"requestURI\":\"" + req.getRequestURI() + "\"," +
            "\"servletPath\":\"" + req.getServletPath() + "\"," +
            "\"contextPath\":\"" + req.getContextPath() + "\"," +
            "\"vulnerability\":\"CVE-2018-1304: context root accessible without authentication\"" +
        "}");
    }
}
