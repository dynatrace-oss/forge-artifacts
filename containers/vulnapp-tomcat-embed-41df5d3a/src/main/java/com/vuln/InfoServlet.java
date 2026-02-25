package com.vuln;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Info servlet returning security constraint configuration details.
 */
public class InfoServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        resp.getWriter().write("{" +
            "\"cve\":\"CVE-2018-1304\"," +
            "\"tomcatVersion\":\"9.0.4\"," +
            "\"vulnerability\":\"Security constraints with empty URL pattern are ignored\"," +
            "\"securityConstraints\":[" +
                "{\"pattern\":\"\",\"role\":\"admin\",\"note\":\"Context root - VULNERABLE (constraint ignored)\"}," +
                "{\"pattern\":\"/admin/*\",\"role\":\"admin\",\"note\":\"Admin paths - works correctly\"}" +
            "]," +
            "\"testEndpoints\":[" +
                "{\"path\":\"/\",\"expected\":\"401 (protected)\",\"actual\":\"200 (BYPASSED!)\"}," +
                "{\"path\":\"/admin/secret\",\"expected\":\"401 (protected)\",\"actual\":\"401 (correct)\"}," +
                "{\"path\":\"/api/health\",\"expected\":\"200\",\"actual\":\"200\"}" +
            "]" +
        "}");
    }
}
