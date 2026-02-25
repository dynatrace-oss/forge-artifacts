package com.vuln;

import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpServletRequest;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2016-9879");
        resp.put("package", "spring-security-web:4.1.3.RELEASE");
        resp.put("vulnerable", true);
        return resp;
    }

    @GetMapping("/public/info")
    public Map<String, Object> publicInfo() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("message", "This is a public endpoint");
        resp.put("access_level", "public");
        return resp;
    }

    /**
     * Protected admin endpoint - should only be accessible with ADMIN role.
     * CVE-2016-9879: URL-encoded slashes in path parameters can bypass
     * the security constraint on /admin/** when DefaultHttpFirewall
     * doesn't validate encoded slashes.
     */
    @GetMapping("/admin/secret")
    public Map<String, Object> adminSecret(HttpServletRequest request) {
        Map<String, Object> resp = new HashMap<>();
        resp.put("message", "SECRET ADMIN DATA - This should be protected!");
        resp.put("access_level", "admin");
        resp.put("requestURI", request.getRequestURI());
        resp.put("servletPath", request.getServletPath());
        resp.put("pathInfo", request.getPathInfo());
        return resp;
    }

    /**
     * Additional admin endpoint at a deeper path for testing bypass.
     */
    @GetMapping("/admin/users/list")
    public Map<String, Object> adminUsers(HttpServletRequest request) {
        Map<String, Object> resp = new HashMap<>();
        resp.put("message", "ADMIN USER LIST - Protected data!");
        resp.put("users", Arrays.asList("admin", "user1", "user2"));
        resp.put("requestURI", request.getRequestURI());
        return resp;
    }

    /**
     * Diagnostic endpoint to show how the firewall processes the request.
     */
    @GetMapping("/public/debug")
    public Map<String, Object> debug(HttpServletRequest request) {
        Map<String, Object> resp = new HashMap<>();
        resp.put("requestURI", request.getRequestURI());
        resp.put("servletPath", request.getServletPath());
        resp.put("pathInfo", request.getPathInfo());
        resp.put("contextPath", request.getContextPath());
        resp.put("queryString", request.getQueryString());
        return resp;
    }
}
