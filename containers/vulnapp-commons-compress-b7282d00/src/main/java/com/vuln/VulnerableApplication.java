package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.apache.commons.compress.archivers.zip.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

@SpringBootApplication
@RestController
public class VulnerableApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnerableApplication.class, args);
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "UP");
        result.put("application", "commons-compress-dos-demo");
        result.put("commons_compress_version", "1.18");
        result.put("cve", "CVE-2019-12402");
        return result;
    }

    /**
     * Normal ZIP creation - works fine with valid filenames.
     */
    @PostMapping("/api/zip")
    public Map<String, Object> createZip(@RequestParam(defaultValue = "test.txt") String filename) {
        Map<String, Object> result = new HashMap<>();
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ZipArchiveOutputStream zaos = new ZipArchiveOutputStream(baos);
            ZipArchiveEntry entry = new ZipArchiveEntry(filename);
            zaos.putArchiveEntry(entry);
            zaos.write("test content".getBytes(StandardCharsets.UTF_8));
            zaos.closeArchiveEntry();
            zaos.close();
            result.put("success", true);
            result.put("filename", filename);
            result.put("zip_size", baos.size());
        } catch (Exception e) {
            result.put("success", false);
            result.put("error", e.getClass().getName() + ": " + e.getMessage());
        }
        return result;
    }

    /**
     * Tests encode() via ZipArchiveOutputStream with problematic filenames.
     * NioZipEncoding.encode() is called internally by putArchiveEntry().
     * A partial surrogate pair causes infinite loop in vulnerable version (1.15-1.18).
     */
    @GetMapping("/api/test-encode")
    public Map<String, Object> testEncode(@RequestParam(defaultValue = "normal") String mode,
                                           @RequestParam(defaultValue = "3") int timeoutSec) {
        Map<String, Object> result = new HashMap<>();
        result.put("mode", mode);

        final String testFilename;
        switch (mode) {
            case "surrogate_high":
                testFilename = "\uD83C";
                result.put("description", "Orphan high surrogate (\\uD83C) - triggers infinite loop in NioZipEncoding.encode()");
                break;
            case "surrogate_low":
                testFilename = "\uDF08";
                result.put("description", "Orphan low surrogate (\\uDF08) - triggers infinite loop");
                break;
            case "surrogate_mixed":
                testFilename = "file_\uD83C_test.txt";
                result.put("description", "Embedded orphan surrogate in filename");
                break;
            case "surrogate_pair":
                testFilename = "\uD83C\uDF08.txt";
                result.put("description", "Valid surrogate pair (rainbow emoji) - should complete normally");
                break;
            case "normal":
            default:
                testFilename = "hello.txt";
                result.put("description", "Normal filename - should complete normally");
                break;
        }

        ExecutorService executor = Executors.newSingleThreadExecutor();
        long startTime = System.nanoTime();
        try {
            Future<Map<String, Object>> future = executor.submit(() -> {
                Map<String, Object> encResult = new HashMap<>();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                ZipArchiveOutputStream zaos = new ZipArchiveOutputStream(baos);
                ZipArchiveEntry entry = new ZipArchiveEntry(testFilename);
                zaos.putArchiveEntry(entry);
                zaos.write("data".getBytes(StandardCharsets.UTF_8));
                zaos.closeArchiveEntry();
                zaos.close();
                encResult.put("completed", true);
                encResult.put("zip_size", baos.size());
                return encResult;
            });

            Map<String, Object> encResult = future.get(timeoutSec, TimeUnit.SECONDS);
            long elapsed = (System.nanoTime() - startTime) / 1_000_000;
            result.put("completed", true);
            result.put("elapsed_ms", elapsed);
            result.put("zip_size", encResult.get("zip_size"));
            result.put("vulnerable", false);
        } catch (TimeoutException e) {
            long elapsed = (System.nanoTime() - startTime) / 1_000_000;
            result.put("completed", false);
            result.put("elapsed_ms", elapsed);
            result.put("timeout", true);
            result.put("vulnerable", true);
            result.put("evidence", "NioZipEncoding.encode() entered infinite loop via ZipArchiveOutputStream.putArchiveEntry() - did not complete within " + timeoutSec + "s");
        } catch (Exception e) {
            long elapsed = (System.nanoTime() - startTime) / 1_000_000;
            result.put("completed", false);
            result.put("elapsed_ms", elapsed);
            result.put("error", e.getClass().getName() + ": " + e.getMessage());
        } finally {
            executor.shutdownNow();
        }

        return result;
    }

    /**
     * Tests thread exhaustion via multiple concurrent requests with surrogate filenames.
     * Each request blocks a server thread indefinitely = DoS.
     */
    @GetMapping("/api/test-thread-exhaustion")
    public Map<String, Object> testThreadExhaustion(@RequestParam(defaultValue = "3") int threads,
                                                      @RequestParam(defaultValue = "3") int timeoutSec) {
        Map<String, Object> result = new HashMap<>();
        result.put("description", "Launch multiple ZIP encode threads with surrogate filename to demonstrate thread exhaustion");
        result.put("threads_requested", threads);

        ExecutorService executor = Executors.newFixedThreadPool(threads);
        List<Future<?>> futures = new ArrayList<>();
        long startTime = System.nanoTime();

        for (int i = 0; i < threads; i++) {
            futures.add(executor.submit(() -> {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try {
                    ZipArchiveOutputStream zaos = new ZipArchiveOutputStream(baos);
                    ZipArchiveEntry entry = new ZipArchiveEntry("\uD83C");
                    zaos.putArchiveEntry(entry); // This will hang
                } catch (Exception ignored) {}
            }));
        }

        // Wait briefly then check how many are still running
        try { Thread.sleep(timeoutSec * 1000L); } catch (InterruptedException ignored) {}

        int blocked = 0;
        for (Future<?> f : futures) {
            if (!f.isDone()) blocked++;
        }

        long elapsed = (System.nanoTime() - startTime) / 1_000_000;
        result.put("threads_blocked", blocked);
        result.put("threads_completed", threads - blocked);
        result.put("elapsed_ms", elapsed);
        result.put("vulnerable", blocked > 0);
        if (blocked > 0) {
            result.put("evidence", blocked + "/" + threads + " threads blocked in infinite loop in NioZipEncoding.encode()");
        }

        executor.shutdownNow();
        return result;
    }
}
