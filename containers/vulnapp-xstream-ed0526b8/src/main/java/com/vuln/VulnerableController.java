package com.vuln;

import com.thoughtworks.xstream.XStream;
import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2020-26259");
        resp.put("package", "xstream:1.4.14");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Create a target file that the exploit will attempt to delete.
     */
    @PostMapping("/vulnerable/setup")
    public Map<String, Object> setupTargetFile() {
        Map<String, Object> resp = new HashMap<>();
        try {
            File target = new File("/tmp/target_file.txt");
            FileWriter fw = new FileWriter(target);
            fw.write("This file should be deleted by the exploit");
            fw.close();
            resp.put("created", true);
            resp.put("file", target.getAbsolutePath());
            resp.put("exists", target.exists());
            System.out.println("[VULN] Target file created: " + target.getAbsolutePath());
        } catch (IOException e) {
            resp.put("error", e.getMessage());
        }
        return resp;
    }

    /**
     * Check if a file exists (used to verify deletion).
     */
    @GetMapping("/vulnerable/check")
    public Map<String, Object> checkFile(@RequestParam(defaultValue="/tmp/target_file.txt") String path) {
        File f = new File(path);
        Map<String, Object> resp = new HashMap<>();
        resp.put("path", path);
        resp.put("exists", f.exists());
        return resp;
    }

    /**
     * Vulnerable endpoint: deserializes XML using XStream with default security.
     * CVE-2020-26259: ReadAllStream$FileStream gadget triggers file deletion.
     * setupSecurity() deny list does not include ReadAllStream$FileStream (fixed in 1.4.15).
     * fromXML() deserializes the gadget - when the FileStream is read/closed, its tempFile is deleted.
     */
    @PostMapping(value = "/vulnerable/xstream", consumes = "application/xml")
    public Map<String, Object> deserializeXml(@RequestBody String xml) {
        Map<String, Object> resp = new HashMap<>();
        try {
            System.out.println("[VULN] XStream.fromXML called with XML payload");
            XStream xstream = new XStream();
            Object result = xstream.fromXML(xml);
            resp.put("success", true);
            resp.put("result_type", result != null ? result.getClass().getName() : "null");
            System.out.println("[VULN] Deserialization completed: " + (result != null ? result.getClass().getName() : "null"));
        } catch (Exception e) {
            System.out.println("[VULN] Deserialization error (may be expected): " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage());
        }
        return resp;
    }
}
