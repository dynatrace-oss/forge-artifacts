package com.vuln;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    private static final Logger logger = LoggerFactory.getLogger(VulnerableController.class);
    private static final int RECEIVER_PORT = 4561;

    @GetMapping("/")
    public Map<String, Object> health() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Logback Receiver DoS Vulnerable App");
        response.put("vulnerability", "CVE-2023-6378");
        response.put("cwe", "CWE-502");
        response.put("logback_version", "1.4.11");
        response.put("receiver_port", RECEIVER_PORT);
        response.put("message", "Logback receiver listening on port " + RECEIVER_PORT);
        return response;
    }

    @GetMapping("/api/health")
    public Map<String, Object> apiHealth() {
        return health();
    }

    @GetMapping("/vulnerable")
    public Map<String, Object> vulnerable() {
        Map<String, Object> response = new HashMap<>();
        response.put("vulnerability", "CVE-2023-6378");
        response.put("description", "Logback receiver deserializes log events without validation");
        response.put("attack_vector", "Send poisoned serialized objects to port " + RECEIVER_PORT);
        response.put("impact", "Denial of Service via deserialization attack");
        response.put("receiver_port", RECEIVER_PORT);

        logger.info("Vulnerable endpoint accessed - receiver is listening on port {}", RECEIVER_PORT);

        return response;
    }
}
