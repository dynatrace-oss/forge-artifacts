package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
public class SqlController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "UP");
        result.put("app", "h2-rce-demo");
        result.put("h2_version", org.h2.engine.Constants.getVersion());
        return result;
    }

    @PostMapping("/api/sql")
    public Map<String, Object> executeSql(@RequestBody Map<String, String> request) {
        String sql = request.get("sql");
        Map<String, Object> response = new HashMap<>();
        try {
            String upper = sql.trim().toUpperCase();
            if (upper.startsWith("CREATE") || upper.startsWith("DROP") || upper.startsWith("INSERT")) {
                jdbcTemplate.execute(sql);
                response.put("status", "success");
                response.put("message", "Statement executed");
            } else {
                List<Map<String, Object>> results = jdbcTemplate.queryForList(sql);
                response.put("status", "success");
                response.put("results", results);
            }
        } catch (Exception e) {
            response.put("status", "error");
            response.put("message", e.getMessage());
            response.put("exception", e.getClass().getName());
        }
        return response;
    }
}
