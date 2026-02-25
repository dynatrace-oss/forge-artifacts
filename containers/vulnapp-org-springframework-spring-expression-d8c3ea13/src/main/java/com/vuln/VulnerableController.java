package com.vuln;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;

import java.util.HashMap;
import java.util.Map;

/**
 * Vulnerable controller demonstrating CVE-2023-20861
 * 
 * Vulnerability: User-controlled SpEL expression evaluation without proper safeguards
 * can lead to resource exhaustion via regex backtracking or complex expressions.
 * 
 * Attack vector: Send crafted SpEL expressions that:
 * 1. Use regex with catastrophic backtracking patterns
 * 2. Create deeply nested or recursive expressions
 * 3. Cause excessive CPU/memory consumption
 * 4. Trigger DoS condition
 */
@RestController
public class VulnerableController {

    /**
     * Health check endpoint
     */
    @GetMapping({"/", "/health", "/api/health"})
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "UP");
        response.put("service", "spring-spel-dos");
        response.put("cve", "CVE-2023-20861");
        response.put("framework", "Spring Framework 6.0.6");
        return ResponseEntity.ok(response);
    }

    /**
     * Vulnerable SpEL evaluation endpoint
     * 
     * VULNERABLE: Evaluates user-provided SpEL expressions without safeguards
     * This allows attackers to craft expressions that cause resource exhaustion
     */
    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> evaluateExpression(@RequestBody Map<String, String> payload) {
        Map<String, Object> response = new HashMap<>();
        
        try {
            String expression = payload.get("expression");
            
            if (expression == null || expression.isEmpty()) {
                response.put("error", "Expression is required");
                return ResponseEntity.badRequest().body(response);
            }
            
            System.out.println("[VULN-SpEL] Evaluating expression: " + expression);
            
            // VULNERABLE CODE: Direct SpEL evaluation without timeout or complexity limits
            ExpressionParser parser = new SpelExpressionParser();
            StandardEvaluationContext context = new StandardEvaluationContext();
            
            // Add some context variables
            context.setVariable("name", "test");
            context.setVariable("value", "example");
            
            long startTime = System.currentTimeMillis();
            
            // This is the vulnerable evaluation - no safeguards against malicious expressions
            Object result = parser.parseExpression(expression).getValue(context);
            
            long endTime = System.currentTimeMillis();
            long duration = endTime - startTime;
            
            System.out.println("[VULN-SpEL] Expression evaluated in " + duration + "ms");
            System.out.println("[VULN-SpEL] Result: " + result);
            
            response.put("success", true);
            response.put("expression", expression);
            response.put("result", result != null ? result.toString() : "null");
            response.put("evaluation_time_ms", duration);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.err.println("[VULN-SpEL] Error evaluating expression: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("error", e.getMessage());
            response.put("error_type", e.getClass().getSimpleName());
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Test endpoint for validating SpEL functionality
     */
    @GetMapping("/test")
    public ResponseEntity<Map<String, Object>> test() {
        Map<String, Object> response = new HashMap<>();
        
        try {
            ExpressionParser parser = new SpelExpressionParser();
            Object result = parser.parseExpression("'Hello ' + 'World'").getValue();
            
            response.put("success", true);
            response.put("test_expression", "'Hello ' + 'World'");
            response.put("result", result);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }
}