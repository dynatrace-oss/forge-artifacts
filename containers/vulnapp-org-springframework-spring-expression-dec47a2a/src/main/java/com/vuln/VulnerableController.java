package com.vuln;

import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.EvaluationContext;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;
import java.util.ArrayList;
import java.util.List;

@RestController
public class VulnerableController {

    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/")
    public String health() {
        return "Spring Expression DoS Demo - CVE-2024-38808";
    }

    @GetMapping("/api/health")
    public Map<String, String> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("vulnerability", "CVE-2024-38808");
        response.put("package", "spring-expression:5.3.38");
        return response;
    }

    @PostMapping("/api/health")
    public Map<String, String> apiHealthPost() {
        return apiHealth();
    }

    @GetMapping("/vulnerable")
    public String vulnerableInfo() {
        return "POST SpEL expression to /vulnerable endpoint for evaluation with SimpleEvaluationContext";
    }

    /**
     * Vulnerable endpoint using SimpleEvaluationContext.forReadOnlyDataBinding()
     * that does NOT prevent assignment operators (pre-fix behavior).
     *
     * CVE-2024-38808: Assignment operators (=, ++, --) work despite 'read-only'
     * configuration, allowing resource exhaustion through repeated modifications.
     */
    @PostMapping("/vulnerable")
    public Map<String, Object> evaluateExpression(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();

        try {
            String expression = request.get("expression");

            if (expression == null || expression.isEmpty()) {
                response.put("error", "No expression provided");
                response.put("example", "{'expression': '#list[0]++'}");
                return response;
            }

            // Create a data object for expression evaluation
            Map<String, Object> dataContext = new HashMap<>();
            List<Integer> list = new ArrayList<>();
            list.add(0);
            dataContext.put("list", list);
            dataContext.put("counter", 0);

            // VULNERABLE: SimpleEvaluationContext.forReadOnlyDataBinding()
            // In versions < 5.3.39, this does NOT prevent assignment operators
            // User can use =, ++, -- operators despite 'read-only' intent
            EvaluationContext context = SimpleEvaluationContext
                .forReadOnlyDataBinding()
                .build();

            long startTime = System.currentTimeMillis();
            Expression exp = parser.parseExpression(expression);
            Object result = exp.getValue(context, dataContext);
            long endTime = System.currentTimeMillis();

            response.put("result", result);
            response.put("evaluation_time_ms", endTime - startTime);
            response.put("context_after", dataContext);
            response.put("status", "success");

        } catch (Exception e) {
            response.put("error", e.getClass().getSimpleName());
            response.put("message", e.getMessage());
            response.put("status", "error");
        }

        return response;
    }
}
