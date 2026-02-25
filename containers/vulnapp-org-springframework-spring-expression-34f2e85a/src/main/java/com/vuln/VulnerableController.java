package com.vuln;

import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    // SpEL parser without length limits (vulnerable pattern)
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/")
    public String health() {
        return "Spring Expression DoS Demo - CVE-2023-20863";
    }

    @GetMapping("/api/health")
    public Map<String, String> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("vulnerability", "CVE-2023-20863");
        response.put("package", "spring-expression:5.3.26");
        return response;
    }

    @PostMapping("/api/health")
    public Map<String, String> apiHealthPost() {
        return apiHealth();
    }

    @GetMapping("/vulnerable")
    public String vulnerableInfo() {
        return "POST SpEL expression to /vulnerable endpoint for evaluation";
    }

    /**
     * Vulnerable endpoint that evaluates user-provided SpEL expressions
     * without length validation (pre-fix behavior).
     *
     * CVE-2023-20863: Expressions exceeding reasonable length cause DoS
     * through resource exhaustion during parsing.
     */
    @PostMapping("/vulnerable")
    public Map<String, Object> evaluateExpression(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();

        try {
            String expression = request.get("expression");

            if (expression == null || expression.isEmpty()) {
                response.put("error", "No expression provided");
                response.put("example", "{'expression': '2 + 2'}");
                return response;
            }

            // Log expression length for monitoring
            response.put("expression_length", expression.length());

            // VULNERABLE: No length check before parsing (pre-fix behavior)
            // In vulnerable versions (< 5.3.27), expressions of any length are accepted
            // and parsed, potentially causing resource exhaustion
            long startTime = System.currentTimeMillis();
            Expression exp = parser.parseExpression(expression);
            Object result = exp.getValue();
            long endTime = System.currentTimeMillis();

            response.put("result", result);
            response.put("evaluation_time_ms", endTime - startTime);
            response.put("status", "success");

        } catch (Exception e) {
            response.put("error", e.getClass().getSimpleName());
            response.put("message", e.getMessage());
            response.put("status", "error");
        }

        return response;
    }
}
