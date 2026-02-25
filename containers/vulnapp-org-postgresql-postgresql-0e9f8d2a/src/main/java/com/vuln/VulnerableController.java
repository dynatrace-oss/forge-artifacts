package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import javax.sql.DataSource;
import java.sql.*;
import java.util.*;
import java.io.PrintWriter;
import java.io.StringWriter;

@RestController
public class VulnerableController {

    @Autowired
    private DataSource dataSource;

    @GetMapping("/")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("application", "PostgreSQL JDBC SQL Injection Test");
        response.put("vulnerability", "CVE-2024-1597 (GHSA-24rp-q3w6-vc56)");
        response.put("config", "preferQueryMode=simple (VULNERABLE)");
        return response;
    }

    @GetMapping("/api/health")
    public Map<String, String> apiHealth() {
        return health();
    }

    /**
     * Vulnerable endpoint: SQL injection via negated numeric and string parameters
     * Pattern: SELECT -?, ? where user controls both parameters
     */
    @PostMapping("/vulnerable")
    public Map<String, Object> vulnerableQuery(
            @RequestParam("value") int value,
            @RequestParam("filter") String filter) {

        Map<String, Object> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            // Vulnerable SQL pattern: negated numeric parameter followed by string parameter
            // When preferQueryMode=simple, this allows SQL injection
            String sql = "SELECT -?, ?";

            PreparedStatement stmt = conn.prepareStatement(sql);
            stmt.setInt(1, value);
            stmt.setString(2, filter);

            ResultSet rs = stmt.executeQuery();

            List<Map<String, Object>> results = new ArrayList<>();
            ResultSetMetaData metaData = rs.getMetaData();
            int columnCount = metaData.getColumnCount();

            while (rs.next()) {
                Map<String, Object> row = new HashMap<>();
                for (int i = 1; i <= columnCount; i++) {
                    row.put(metaData.getColumnName(i), rs.getObject(i));
                }
                results.add(row);
            }

            response.put("success", true);
            response.put("results", results);
            response.put("rowCount", results.size());
            response.put("columnCount", columnCount);

        } catch (SQLException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
            response.put("sqlState", e.getSQLState());
            // Include full stack trace for debugging
            StringWriter sw = new StringWriter();
            e.printStackTrace(new PrintWriter(sw));
            response.put("stackTrace", sw.toString());
        }

        return response;
    }

    /**
     * Additional vulnerable endpoint with realistic query pattern
     */
    @PostMapping("/api/calculate")
    public Map<String, Object> calculateWithFilter(
            @RequestParam("offset") int offset,
            @RequestParam("comment") String comment) {

        Map<String, Object> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            // Simulates calculation with offset and comment
            // Pattern: SELECT 100 - ?, ? (vulnerable to SQL injection)
            String sql = "SELECT 100 - ?, ?";

            PreparedStatement stmt = conn.prepareStatement(sql);
            stmt.setInt(1, offset);
            stmt.setString(2, comment);

            ResultSet rs = stmt.executeQuery();

            List<Map<String, Object>> results = new ArrayList<>();
            ResultSetMetaData metaData = rs.getMetaData();

            while (rs.next()) {
                Map<String, Object> row = new HashMap<>();
                for (int i = 1; i <= metaData.getColumnCount(); i++) {
                    row.put("col" + i, rs.getObject(i));
                }
                results.add(row);
            }

            response.put("success", true);
            response.put("calculation", results);

        } catch (SQLException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
        }

        return response;
    }

    /**
     * Initialize test database with sample data
     */
    @PostMapping("/init")
    public Map<String, String> initDatabase() {
        Map<String, String> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            Statement stmt = conn.createStatement();

            // Create test tables
            stmt.execute("DROP TABLE IF EXISTS users CASCADE");
            stmt.execute("DROP TABLE IF EXISTS secrets CASCADE");

            stmt.execute("CREATE TABLE users (id SERIAL PRIMARY KEY, username VARCHAR(100), role VARCHAR(50))");
            stmt.execute("INSERT INTO users (username, role) VALUES ('admin', 'ADMIN'), ('user1', 'USER'), ('user2', 'USER')");

            stmt.execute("CREATE TABLE secrets (id SERIAL PRIMARY KEY, data VARCHAR(200))");
            stmt.execute("INSERT INTO secrets (data) VALUES ('SECRET_API_KEY=sk_prod_abc123xyz'), ('DB_PASSWORD=SuperSecretPass123')");

            response.put("status", "success");
            response.put("message", "Database initialized with test data");

        } catch (SQLException e) {
            response.put("status", "error");
            response.put("message", e.getMessage());
        }

        return response;
    }
}
