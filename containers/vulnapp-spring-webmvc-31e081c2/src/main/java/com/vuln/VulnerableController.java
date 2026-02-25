package com.vuln;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpHeaders;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.HashMap;
import java.util.Map;

/**
 * Controller exposing CVE-2020-5397 vulnerability
 * State-changing endpoints accessible via CORS preflight
 */
@RestController
public class VulnerableController {

    // Simulated state that can be modified
    private static final AtomicInteger actionCounter = new AtomicInteger(0);
    private static final Map<String, String> settings = new HashMap<>();

    static {
        settings.put("notification", "enabled");
        settings.put("theme", "light");
        settings.put("language", "en");
    }

    @GetMapping("/")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("Spring WebMVC CSRF Demo - CVE-2020-5397 - CORS Enabled");
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, Object>> apiHealth() {
        Map<String, Object> health = new HashMap<>();
        health.put("status", "healthy");
        health.put("cve", "CVE-2020-5397");
        health.put("vulnerable", true);
        health.put("config", "CORS globally enabled with allowedOrigins=*");
        health.put("actionCount", actionCounter.get());
        return ResponseEntity.ok(health);
    }

    /**
     * VULNERABLE: State-changing action via GET request
     * This endpoint can be triggered via CORS preflight + GET combination
     * In CVE-2020-5397, Chrome sends TLS client certs in preflight,
     * allowing authenticated CSRF on non-authenticated endpoints
     */
    @GetMapping("/api/action")
    @CrossOrigin(origins = "*")
    public ResponseEntity<Map<String, Object>> performAction(
            @RequestParam(value = "type", defaultValue = "default") String type,
            @RequestHeader(value = "Origin", required = false) String origin,
            @RequestHeader(value = "X-Custom-Header", required = false) String customHeader) {

        System.out.println("[VULN] Action endpoint called");
        System.out.println("[VULN] Origin header: " + origin);
        System.out.println("[VULN] Custom header: " + customHeader);

        // Perform state-changing action (simulate side effect)
        int count = actionCounter.incrementAndGet();

        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("actionPerformed", true);
        result.put("actionType", type);
        result.put("totalActions", count);
        result.put("origin", origin);
        result.put("message", "Action performed successfully - this demonstrates CVE-2020-5397");
        result.put("warning", "This action was triggered cross-origin without proper CSRF protection");

        if (origin != null && !origin.isEmpty()) {
            result.put("csrfVulnerable", true);
            result.put("attackVector", "Cross-origin request from: " + origin);
        }

        return ResponseEntity.ok(result);
    }

    /**
     * VULNERABLE: Settings update via CORS preflight + POST
     */
    @PostMapping("/api/update")
    @CrossOrigin(origins = "*")
    public ResponseEntity<Map<String, Object>> updateSettings(
            @RequestParam(value = "key", required = false) String key,
            @RequestParam(value = "value", required = false) String value,
            @RequestHeader(value = "Origin", required = false) String origin) {

        System.out.println("[VULN] Update endpoint called");
        System.out.println("[VULN] Origin: " + origin);
        System.out.println("[VULN] Key: " + key + ", Value: " + value);

        Map<String, Object> result = new HashMap<>();

        if (key != null && value != null) {
            String oldValue = settings.put(key, value);
            result.put("success", true);
            result.put("key", key);
            result.put("oldValue", oldValue);
            result.put("newValue", value);
            result.put("message", "Setting updated - CVE-2020-5397 allows this via CORS");
        } else {
            result.put("success", false);
            result.put("message", "Missing key or value parameter");
        }

        result.put("currentSettings", new HashMap<>(settings));
        result.put("origin", origin);

        return ResponseEntity.ok(result);
    }

    /**
     * Explicit OPTIONS handler to show preflight handling
     */
    @RequestMapping(value = "/**", method = RequestMethod.OPTIONS)
    public ResponseEntity<String> handleOptions(
            @RequestHeader(value = "Origin", required = false) String origin,
            @RequestHeader(value = "Access-Control-Request-Method", required = false) String requestMethod,
            @RequestHeader(value = "Access-Control-Request-Headers", required = false) String requestHeaders) {

        System.out.println("[VULN] CORS Preflight received!");
        System.out.println("[VULN] Origin: " + origin);
        System.out.println("[VULN] Requested Method: " + requestMethod);
        System.out.println("[VULN] Requested Headers: " + requestHeaders);

        HttpHeaders headers = new HttpHeaders();
        headers.add("Access-Control-Allow-Origin", "*");
        headers.add("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        headers.add("Access-Control-Allow-Headers", "*");
        headers.add("Access-Control-Max-Age", "3600");

        return ResponseEntity.ok()
            .headers(headers)
            .body("CORS Preflight OK - CVE-2020-5397 Vulnerable");
    }

    /**
     * Get current state to verify CSRF effects
     */
    @GetMapping("/api/state")
    public ResponseEntity<Map<String, Object>> getState() {
        Map<String, Object> state = new HashMap<>();
        state.put("actionCounter", actionCounter.get());
        state.put("settings", new HashMap<>(settings));
        state.put("message", "Use this endpoint to verify state changes from CSRF attacks");
        return ResponseEntity.ok(state);
    }
}
