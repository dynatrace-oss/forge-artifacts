package com.vuln;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Servlet at /admin/secret - protected by /admin/* constraint.
 * This constraint works correctly (proves security is active).
 */
public class ProtectedPathServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        String user = req.getRemoteUser();
        resp.getWriter().write("{" +
            "\"message\":\"You accessed the admin secret!\"," +
            "\"authenticated\":" + (user != null) + "," +
            "\"user\":\"" + (user != null ? user : "anonymous") + "\"," +
            "\"requestURI\":\"" + req.getRequestURI() + "\"" +
        "}");
    }
}
