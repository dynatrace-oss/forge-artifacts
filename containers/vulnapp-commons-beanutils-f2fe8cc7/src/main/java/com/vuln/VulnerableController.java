package com.vuln;

import org.apache.commons.beanutils.PropertyUtils;
import org.apache.commons.beanutils.BeanUtils;
import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public class VulnerableController {

    // Sample bean to demonstrate the vulnerability
    public static class UserBean {
        private String name = "admin";
        private String email = "admin@example.com";
        private String role = "user";

        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getRole() { return role; }
        public void setRole(String role) { this.role = role; }
    }

    @GetMapping("/")
    public Map<String, Object> index() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2019-10086");
        resp.put("package", "commons-beanutils:1.9.3");
        resp.put("vulnerable", true);
        return resp;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2019-10086");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Vulnerable endpoint: accesses bean properties using user-controlled path.
     * CVE-2019-10086: PropertyUtils.getProperty does not block 'class' property
     * by default, allowing traversal to ClassLoader.
     */
    @GetMapping("/vulnerable/property")
    public Map<String, Object> getProperty(@RequestParam String path) {
        Map<String, Object> resp = new HashMap<>();
        UserBean bean = new UserBean();
        try {
            System.out.println("[VULN] PropertyUtils.getProperty called with path: " + path);
            Object value = PropertyUtils.getProperty(bean, path);
            resp.put("path", path);
            resp.put("value", value != null ? value.toString() : "null");
            resp.put("value_class", value != null ? value.getClass().getName() : "null");
            resp.put("success", true);

            if (path.contains("class")) {
                System.out.println("[VULN] WARNING: class property traversal detected!");
                System.out.println("[VULN] Path: " + path + " -> Value: " + value);
                resp.put("vulnerability_triggered", true);
                resp.put("warning", "class property traversal succeeded - CVE-2019-10086 confirmed");
            }
        } catch (Exception e) {
            System.out.println("[VULN] PropertyUtils.getProperty failed: " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("path", path);
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);

            if (e instanceof java.lang.NoSuchMethodException && path.contains("class")) {
                resp.put("patched", true);
                resp.put("info", "class property suppressed - SuppressPropertiesBeanIntrospector active");
            }
        }
        return resp;
    }

    /**
     * Vulnerable endpoint: populates bean properties from user-controlled map.
     * This simulates Struts 1.x ActionForm population via HTTP parameters.
     */
    @PostMapping("/vulnerable/populate")
    public Map<String, Object> populateBean(@RequestBody Map<String, String> properties) {
        Map<String, Object> resp = new HashMap<>();
        UserBean bean = new UserBean();
        try {
            System.out.println("[VULN] BeanUtils.populate called with properties: " + properties.keySet());
            BeanUtils.populate(bean, properties);
            resp.put("populated", true);
            resp.put("bean_name", bean.getName());
            resp.put("bean_email", bean.getEmail());
            resp.put("bean_role", bean.getRole());

            for (String key : properties.keySet()) {
                if (key.contains("class")) {
                    System.out.println("[VULN] WARNING: class property in populate params!");
                    resp.put("vulnerability_triggered", true);
                }
            }
        } catch (Exception e) {
            System.out.println("[VULN] BeanUtils.populate failed: " + e.getMessage());
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("populated", false);
        }
        return resp;
    }

    /**
     * Introspector status: shows whether SuppressPropertiesBeanIntrospector is active.
     */
    @GetMapping("/vulnerable/introspector-status")
    public Map<String, Object> introspectorStatus() {
        Map<String, Object> resp = new HashMap<>();
        UserBean bean = new UserBean();
        try {
            // Try to access the class property
            Object classObj = PropertyUtils.getProperty(bean, "class");
            resp.put("class_accessible", true);
            resp.put("class_value", classObj.toString());

            // Try deeper traversal
            try {
                Object loader = PropertyUtils.getProperty(bean, "class.classLoader");
                resp.put("classloader_accessible", true);
                resp.put("classloader_value", loader != null ? loader.getClass().getName() : "null (bootstrap)");
                resp.put("vulnerability_status", "VULNERABLE - class.classLoader accessible");
                System.out.println("[VULN] ClassLoader accessible: " + loader);
            } catch (Exception e) {
                resp.put("classloader_accessible", false);
                resp.put("classloader_error", e.getMessage());
                resp.put("vulnerability_status", "PARTIAL - class accessible but classLoader blocked");
            }
        } catch (NoSuchMethodException e) {
            resp.put("class_accessible", false);
            resp.put("vulnerability_status", "NOT_VULNERABLE - class property suppressed");
        } catch (Exception e) {
            resp.put("error", e.getMessage());
        }
        return resp;
    }
}
