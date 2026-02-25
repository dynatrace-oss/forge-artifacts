package com.vuln;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.xml.DomDriver;
import com.thoughtworks.xstream.io.xml.Dom4JDriver;
import com.thoughtworks.xstream.io.xml.JDomDriver;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2016-3674");
        resp.put("package", "xstream:1.4.8");
        resp.put("vulnerable", true);
        resp.put("drivers", Arrays.asList("DomDriver", "Dom4JDriver", "JDomDriver"));
        return resp;
    }

    /**
     * XXE via DomDriver - constructor sets disallow-doctype-decl to false.
     * Vulnerable function: DomDriver.<init>
     */
    @PostMapping(value = "/vulnerable/dom", consumes = "application/xml")
    public Map<String, Object> deserializeDom(@RequestBody String xml) {
        return deserializeWith("DomDriver", xml, new DomDriver());
    }

    /**
     * XXE via Dom4JDriver - createReader() uses unprotected SAXReader.
     * Vulnerable function: Dom4JDriver.createReader
     */
    @PostMapping(value = "/vulnerable/dom4j", consumes = "application/xml")
    public Map<String, Object> deserializeDom4j(@RequestBody String xml) {
        return deserializeWith("Dom4JDriver", xml, new Dom4JDriver());
    }

    /**
     * XXE via JDomDriver - createReader() uses unprotected SAXBuilder.
     * Vulnerable function: JDomDriver.createReader
     */
    @PostMapping(value = "/vulnerable/jdom", consumes = "application/xml")
    public Map<String, Object> deserializeJdom(@RequestBody String xml) {
        return deserializeWith("JDomDriver", xml, new JDomDriver());
    }

    private Map<String, Object> deserializeWith(String driverName, String xml,
            com.thoughtworks.xstream.io.HierarchicalStreamDriver driver) {
        Map<String, Object> resp = new HashMap<>();
        resp.put("driver", driverName);
        try {
            System.out.println("[VULN] " + driverName + " fromXML called with: "
                + xml.substring(0, Math.min(xml.length(), 200)));
            XStream xstream = new XStream(driver);
            Object result = xstream.fromXML(xml);
            resp.put("success", true);
            resp.put("result_type", result != null ? result.getClass().getName() : "null");
            resp.put("result", result != null ? result.toString() : "null");
            System.out.println("[VULN] " + driverName + " result: " + result);
        } catch (Exception e) {
            System.out.println("[VULN] " + driverName + " error: " + e.getClass().getName()
                + ": " + e.getMessage());
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage() != null ? e.getMessage() : "null");
        }
        return resp;
    }
}
