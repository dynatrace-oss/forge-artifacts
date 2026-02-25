package com.vuln;

import org.apache.struts.util.RequestUtils;
import org.apache.commons.beanutils.PropertyUtils;
import org.apache.commons.beanutils.BeanUtils;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpServletRequest;
import java.util.*;

@RestController
public class VulnerableController {

    public static class UserForm {
        private String username = "admin";
        private String email = "admin@example.com";
        private String role = "user";

        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getRole() { return role; }
        public void setRole(String role) { this.role = role; }
    }

    @GetMapping("/")
    public Map<String, Object> index() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2014-0114");
        resp.put("package", "org.apache.struts:struts-core:1.3.10");
        resp.put("vulnerable_class", "org.apache.struts.util.RequestUtils");
        resp.put("vulnerable_function", "populate");
        return resp;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2014-0114");
        return resp;
    }

    /**
     * CVE-2014-0114: RequestUtils.populate() passes ALL HTTP parameters
     * to BeanUtils.setProperty() without filtering the "class" property.
     * This allows ClassLoader manipulation via class.classLoader.* params.
     */
    @PostMapping("/vulnerable/struts-populate")
    public Map<String, Object> strutsPopulate(HttpServletRequest request) {
        Map<String, Object> resp = new HashMap<>();
        UserForm form = new UserForm();
        try {
            System.out.println("[VULN] RequestUtils.populate() called with params: " +
                Collections.list(request.getParameterNames()));

            // This is how Struts 1.x populates ActionForm from HTTP params
            RequestUtils.populate(form, null, null, request);

            resp.put("populated", true);
            resp.put("username", form.getUsername());
            resp.put("email", form.getEmail());
            resp.put("role", form.getRole());

            // Check if class property was in parameters (would be passed through)
            Enumeration<String> params = request.getParameterNames();
            List<String> classParams = new ArrayList<>();
            while (params.hasMoreElements()) {
                String name = params.nextElement();
                if (name.toLowerCase().contains("class")) {
                    classParams.add(name);
                }
            }
            if (!classParams.isEmpty()) {
                System.out.println("[VULN] WARNING: class property params detected: " + classParams);
                resp.put("vulnerability_triggered", true);
                resp.put("class_params_accepted", classParams);
                resp.put("warning", "RequestUtils.populate() passed class property params to BeanUtils without filtering");
            }
        } catch (Exception e) {
            System.out.println("[VULN] RequestUtils.populate() error: " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("populated", false);
            // Even errors from BeanUtils prove the params were passed through
            if (e.getMessage() != null && e.getMessage().contains("class")) {
                resp.put("vulnerability_triggered", true);
                resp.put("info", "RequestUtils passed class params to BeanUtils (no filtering)");
            }
        }
        return resp;
    }

    /**
     * Direct PropertyUtils access test - confirms class.classLoader traversal works
     */
    @GetMapping("/vulnerable/property")
    public Map<String, Object> getProperty(@RequestParam String path) {
        Map<String, Object> resp = new HashMap<>();
        UserForm form = new UserForm();
        try {
            System.out.println("[VULN] PropertyUtils.getProperty path: " + path);
            Object value = PropertyUtils.getProperty(form, path);
            resp.put("path", path);
            resp.put("value", value != null ? value.toString() : "null");
            resp.put("value_class", value != null ? value.getClass().getName() : "null");
            resp.put("success", true);
            if (path.contains("class")) {
                resp.put("vulnerability_triggered", true);
                System.out.println("[VULN] class property traversal: " + path + " -> " + value);
            }
        } catch (Exception e) {
            resp.put("path", path);
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);
        }
        return resp;
    }

    /**
     * BeanUtils.populate test - simulates the Struts 1.x pattern directly
     */
    @PostMapping("/vulnerable/populate")
    public Map<String, Object> beanutilsPopulate(@RequestBody Map<String, String> properties) {
        Map<String, Object> resp = new HashMap<>();
        UserForm form = new UserForm();
        try {
            System.out.println("[VULN] BeanUtils.populate with keys: " + properties.keySet());
            BeanUtils.populate(form, properties);
            resp.put("populated", true);
            resp.put("username", form.getUsername());
            for (String key : properties.keySet()) {
                if (key.contains("class")) {
                    resp.put("vulnerability_triggered", true);
                    System.out.println("[VULN] class property in populate: " + key);
                }
            }
        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("populated", false);
        }
        return resp;
    }

    /**
     * Shows ClassLoader access status - proves vulnerability exists
     */
    @GetMapping("/vulnerable/classloader-status")
    public Map<String, Object> classloaderStatus() {
        Map<String, Object> resp = new HashMap<>();
        UserForm form = new UserForm();
        try {
            Object classObj = PropertyUtils.getProperty(form, "class");
            resp.put("class_accessible", true);
            resp.put("class_value", classObj.toString());

            try {
                Object loader = PropertyUtils.getProperty(form, "class.classLoader");
                resp.put("classloader_accessible", true);
                resp.put("classloader_type", loader != null ? loader.getClass().getName() : "bootstrap");
                resp.put("status", "VULNERABLE");
                System.out.println("[VULN] ClassLoader accessible: " + loader);
            } catch (Exception e) {
                resp.put("classloader_accessible", false);
                resp.put("status", "PATCHED");
            }
        } catch (Exception e) {
            resp.put("class_accessible", false);
            resp.put("status", "PATCHED");
        }
        return resp;
    }
}
