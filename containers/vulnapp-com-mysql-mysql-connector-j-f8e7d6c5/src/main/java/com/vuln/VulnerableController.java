package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import javax.sql.DataSource;
import java.sql.*;
import java.util.*;

@RestController
public class VulnerableController {

    @Autowired
    private DataSource dataSource;

    @GetMapping("/")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("application", "MySQL Connector/J Vulnerability Test");
        response.put("vulnerability", "CVE-2023-22102 (GHSA-m6vm-37g8-gqvh)");
        response.put("connector_version", "8.0.31 (VULNERABLE)");
        return response;
    }

    @GetMapping("/api/health")
    public Map<String, String> apiHealth() {
        return health();
    }

    @GetMapping("/test-connection")
    public Map<String, Object> testConnection() {
        Map<String, Object> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData metaData = conn.getMetaData();

            response.put("success", true);
            response.put("driver_name", metaData.getDriverName());
            response.put("driver_version", metaData.getDriverVersion());
            response.put("database_product", metaData.getDatabaseProductName());
            response.put("database_version", metaData.getDatabaseProductVersion());
            response.put("jdbc_url", metaData.getURL());

        } catch (SQLException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
        }

        return response;
    }

    @PostMapping("/init")
    public Map<String, String> initDatabase() {
        Map<String, String> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            Statement stmt = conn.createStatement();

            stmt.execute("DROP TABLE IF EXISTS users");
            stmt.execute("DROP TABLE IF EXISTS secrets");

            stmt.execute("CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(100), role VARCHAR(50))");
            stmt.execute("INSERT INTO users (username, role) VALUES ('admin', 'ADMIN'), ('user1', 'USER'), ('user2', 'USER')");

            stmt.execute("CREATE TABLE secrets (id INT AUTO_INCREMENT PRIMARY KEY, data VARCHAR(200))");
            stmt.execute("INSERT INTO secrets (data) VALUES ('SECRET_API_KEY=sk_prod_mysql123xyz'), ('DB_PASSWORD=MySQLSecretPass456')");

            response.put("status", "success");
            response.put("message", "Database initialized with test data");

        } catch (SQLException e) {
            response.put("status", "error");
            response.put("message", e.getMessage());
        }

        return response;
    }

    @PostMapping("/query")
    public Map<String, Object> executeQuery(@RequestParam("sql") String sql) {
        Map<String, Object> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            Statement stmt = conn.createStatement();

            boolean hasResults = stmt.execute(sql);

            if (hasResults) {
                ResultSet rs = stmt.getResultSet();
                ResultSetMetaData metaData = rs.getMetaData();

                List<Map<String, Object>> results = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> row = new HashMap<>();
                    for (int i = 1; i <= metaData.getColumnCount(); i++) {
                        row.put(metaData.getColumnName(i), rs.getObject(i));
                    }
                    results.add(row);
                }

                response.put("success", true);
                response.put("results", results);
                response.put("rowCount", results.size());
            } else {
                response.put("success", true);
                response.put("message", "Query executed, rows affected: " + stmt.getUpdateCount());
            }

        } catch (SQLException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
        }

        return response;
    }

    @GetMapping("/connection-info")
    public Map<String, Object> getConnectionInfo() {
        Map<String, Object> response = new HashMap<>();

        try (Connection conn = dataSource.getConnection()) {
            response.put("catalog", conn.getCatalog());
            response.put("autoCommit", conn.getAutoCommit());
            response.put("transactionIsolation", conn.getTransactionIsolation());
            response.put("readOnly", conn.isReadOnly());
            response.put("clientInfo", conn.getClientInfo());

        } catch (SQLException e) {
            response.put("error", e.getMessage());
        }

        return response;
    }
}
