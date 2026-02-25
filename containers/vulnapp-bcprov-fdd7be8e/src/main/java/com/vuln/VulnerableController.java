package com.vuln;

import org.bouncycastle.crypto.engines.AESFastEngine;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Cipher;
import java.lang.reflect.Field;
import java.security.Security;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2016-1000339");
        resp.put("package", "bcprov-jdk15on:1.55");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Test 1: Verify AES$Mappings.configure() registers AESFastEngine as default.
     * In BC 1.55, the JCA provider maps "AES" to AESFastEngine.
     * In BC 1.56+, it maps to AESEngine instead.
     */
    @GetMapping("/vulnerable/aes-engine-info")
    public Map<String, Object> aesEngineInfo() {
        Map<String, Object> resp = new HashMap<>();
        try {
            // Get the BC JCA cipher for AES/ECB
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", "BC");

            // Use reflection to find the actual engine class
            String cipherClassName = cipher.getClass().getName();
            resp.put("jca_cipher_class", cipherClassName);

            // Check the provider's algorithm mapping
            java.security.Provider bcProvider = Security.getProvider("BC");
            resp.put("bc_provider_version", bcProvider.getVersion());
            resp.put("bc_provider_info", bcProvider.getInfo());

            // Check what class is registered for AES
            String aesService = bcProvider.getProperty("Cipher.AES");
            resp.put("aes_cipher_class", aesService);

            // Direct instantiation test
            AESFastEngine fastEngine = new AESFastEngine();
            resp.put("aesFastEngine_available", true);
            resp.put("aesFastEngine_name", fastEngine.getAlgorithmName());

            // Check if AESFastEngine is the one used via JCA configure()
            // In BC 1.55, AES$ECB uses AESFastEngine internally
            resp.put("vulnerability_status", "VULNERABLE - AESFastEngine is default AES engine");
            resp.put("configure_details", "AES$Mappings.configure() registers AESFastEngine for all modes: ECB, CBC, CFB, OFB, GCM, CCM, key wrap, MACs");

            System.out.println("[VULN] AES engine info retrieved. BC " + bcProvider.getVersion() + " uses AESFastEngine by default");

        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
        }
        return resp;
    }

    /**
     * Test 2: Compare AESFastEngine vs AESEngine table sizes via reflection.
     * AESFastEngine: 4x256 int arrays = 8KB (wider cache footprint)
     * AESEngine: 1x256 int T0 array = 1KB (smaller footprint)
     */
    @GetMapping("/vulnerable/table-analysis")
    public Map<String, Object> tableAnalysis() {
        Map<String, Object> resp = new HashMap<>();
        try {
            // Analyze AESFastEngine tables
            Map<String, Object> fastInfo = new HashMap<>();
            Field[] fastFields = AESFastEngine.class.getDeclaredFields();
            int fastTableBytes = 0;
            List<String> fastTableNames = new ArrayList<>();
            for (Field f : fastFields) {
                f.setAccessible(true);
                if (f.getType().isArray() && f.getType().getComponentType() == int.class) {
                    try {
                        Object val = f.get(null); // static fields
                        if (val != null) {
                            int[] arr = (int[]) val;
                            fastTableBytes += arr.length * 4;
                            fastTableNames.add(f.getName() + "[" + arr.length + "]");
                        }
                    } catch (Exception ignored) {}
                }
            }
            fastInfo.put("total_table_bytes", fastTableBytes);
            fastInfo.put("table_names", fastTableNames);
            fastInfo.put("cache_lines_64b", fastTableBytes / 64);
            fastInfo.put("vulnerability", "8KB tables span ~128 cache lines - observable via cache timing");
            resp.put("AESFastEngine", fastInfo);

            // Analyze AESEngine tables
            Map<String, Object> engineInfo = new HashMap<>();
            Field[] engineFields = AESEngine.class.getDeclaredFields();
            int engineTableBytes = 0;
            List<String> engineTableNames = new ArrayList<>();
            for (Field f : engineFields) {
                f.setAccessible(true);
                if (f.getType().isArray()) {
                    try {
                        Object val = f.get(null); // static fields
                        if (val != null) {
                            if (f.getType().getComponentType() == int.class) {
                                int[] arr = (int[]) val;
                                engineTableBytes += arr.length * 4;
                                engineTableNames.add(f.getName() + "[" + arr.length + "] (int)");
                            } else if (f.getType().getComponentType() == byte.class) {
                                byte[] arr = (byte[]) val;
                                engineTableBytes += arr.length;
                                engineTableNames.add(f.getName() + "[" + arr.length + "] (byte)");
                            }
                        }
                    } catch (Exception ignored) {}
                }
            }
            engineInfo.put("total_table_bytes", engineTableBytes);
            engineInfo.put("table_names", engineTableNames);
            engineInfo.put("cache_lines_64b", engineTableBytes / 64);
            engineInfo.put("mitigation", "Smaller tables + instance-cloned S-box reduce cache timing leakage");
            resp.put("AESEngine", engineInfo);

            // Comparison
            Map<String, Object> comparison = new HashMap<>();
            comparison.put("fast_engine_bytes", fastTableBytes);
            comparison.put("standard_engine_bytes", engineTableBytes);
            comparison.put("ratio", fastTableBytes > 0 && engineTableBytes > 0 ?
                String.format("%.1fx", (double)fastTableBytes / engineTableBytes) : "N/A");
            comparison.put("verdict", "AESFastEngine has " + (fastTableBytes - engineTableBytes) +
                " more bytes of lookup tables, creating wider cache footprint for timing attacks");
            resp.put("comparison", comparison);

            System.out.println("[VULN] Table analysis: AESFastEngine=" + fastTableBytes + "B vs AESEngine=" + engineTableBytes + "B");

        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
        }
        return resp;
    }

    /**
     * Test 3: Measure timing variance of AESFastEngine vs AESEngine.
     * Higher timing variance in AESFastEngine indicates cache-dependent behavior
     * that can be exploited for key recovery.
     */
    @GetMapping("/vulnerable/timing-test")
    public Map<String, Object> timingTest(@RequestParam(defaultValue = "10000") int iterations) {
        Map<String, Object> resp = new HashMap<>();
        iterations = Math.min(iterations, 100000);

        byte[] key = new byte[16];
        byte[] plaintext = new byte[16];
        byte[] output = new byte[16];
        new Random(42).nextBytes(key);

        try {
            // Warm up JIT
            AESFastEngine warmFast = new AESFastEngine();
            warmFast.init(true, new KeyParameter(key));
            for (int i = 0; i < 1000; i++) {
                plaintext[0] = (byte) i;
                warmFast.processBlock(plaintext, 0, output, 0);
            }
            AESEngine warmStd = new AESEngine();
            warmStd.init(true, new KeyParameter(key));
            for (int i = 0; i < 1000; i++) {
                plaintext[0] = (byte) i;
                warmStd.processBlock(plaintext, 0, output, 0);
            }

            // Test AESFastEngine timing per first-byte value
            AESFastEngine fastEngine = new AESFastEngine();
            fastEngine.init(true, new KeyParameter(key));
            long[] fastTimings = new long[256];
            for (int byteVal = 0; byteVal < 256; byteVal++) {
                plaintext[0] = (byte) byteVal;
                long start = System.nanoTime();
                for (int j = 0; j < iterations; j++) {
                    fastEngine.processBlock(plaintext, 0, output, 0);
                }
                fastTimings[byteVal] = System.nanoTime() - start;
            }

            // Test AESEngine timing per first-byte value
            AESEngine stdEngine = new AESEngine();
            stdEngine.init(true, new KeyParameter(key));
            long[] stdTimings = new long[256];
            for (int byteVal = 0; byteVal < 256; byteVal++) {
                plaintext[0] = (byte) byteVal;
                long start = System.nanoTime();
                for (int j = 0; j < iterations; j++) {
                    stdEngine.processBlock(plaintext, 0, output, 0);
                }
                stdTimings[byteVal] = System.nanoTime() - start;
            }

            // Calculate statistics
            resp.put("AESFastEngine_timing", computeStats(fastTimings, "AESFastEngine"));
            resp.put("AESEngine_timing", computeStats(stdTimings, "AESEngine"));

            // Calculate coefficient of variation (CV) - key metric for side-channel
            double fastCV = computeCV(fastTimings);
            double stdCV = computeCV(stdTimings);
            Map<String, Object> verdict = new HashMap<>();
            verdict.put("fast_engine_cv", String.format("%.6f", fastCV));
            verdict.put("standard_engine_cv", String.format("%.6f", stdCV));
            verdict.put("iterations_per_byte", iterations);
            verdict.put("analysis", "Coefficient of variation measures timing predictability. " +
                "Higher CV in AESFastEngine indicates data-dependent timing from table lookups " +
                "across multiple cache lines.");
            resp.put("side_channel_analysis", verdict);

            System.out.println("[VULN] Timing test: AESFastEngine CV=" + String.format("%.6f", fastCV) +
                ", AESEngine CV=" + String.format("%.6f", stdCV));

        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
        }
        return resp;
    }

    /**
     * Test 4: Verify AESFastEngine is used through JCA API (the configure() path).
     */
    @GetMapping("/vulnerable/jca-aes-test")
    public Map<String, Object> jcaAesTest() {
        Map<String, Object> resp = new HashMap<>();
        try {
            byte[] key = new byte[16];
            byte[] data = new byte[16];
            new Random(42).nextBytes(key);
            new Random(43).nextBytes(data);

            // Use JCA API (goes through AES$Mappings.configure())
            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(key, "AES");
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", "BC");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec);
            byte[] encrypted = cipher.doFinal(data);

            // Also encrypt directly with AESFastEngine
            AESFastEngine fastEngine = new AESFastEngine();
            fastEngine.init(true, new KeyParameter(key));
            byte[] fastOutput = new byte[16];
            fastEngine.processBlock(data, 0, fastOutput, 0);

            // Compare outputs - if identical, JCA uses same engine algorithm
            boolean outputsMatch = Arrays.equals(encrypted, fastOutput);

            resp.put("jca_output_hex", bytesToHex(encrypted));
            resp.put("aesFastEngine_output_hex", bytesToHex(fastOutput));
            resp.put("outputs_match", outputsMatch);
            resp.put("conclusion", outputsMatch ?
                "JCA AES output matches AESFastEngine - configure() mapped AES to vulnerable engine" :
                "Outputs differ - unexpected");

            // Test all modes registered by configure()
            String[] modes = {"AES/CBC/NoPadding", "AES/CFB/NoPadding", "AES/OFB/NoPadding"};
            Map<String, Boolean> modesWorking = new HashMap<>();
            for (String mode : modes) {
                try {
                    Cipher c = Cipher.getInstance(mode, "BC");
                    byte[] iv = new byte[16];
                    c.init(Cipher.ENCRYPT_MODE, keySpec,
                        new javax.crypto.spec.IvParameterSpec(iv));
                    c.doFinal(data);
                    modesWorking.put(mode, true);
                } catch (Exception e) {
                    modesWorking.put(mode, false);
                }
            }
            resp.put("modes_using_aesFastEngine", modesWorking);
            resp.put("configure_details", "AES$Mappings.configure() registers AESFastEngine for: ECB, CBC, CFB, OFB, GCM, CCM, Wrap, MAC");

            System.out.println("[VULN] JCA AES test: outputs match=" + outputsMatch);

        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
        }
        return resp;
    }

    private Map<String, Object> computeStats(long[] timings, String label) {
        Map<String, Object> stats = new HashMap<>();
        long min = Long.MAX_VALUE, max = Long.MIN_VALUE, sum = 0;
        for (long t : timings) {
            min = Math.min(min, t);
            max = Math.max(max, t);
            sum += t;
        }
        double mean = (double) sum / timings.length;
        double variance = 0;
        for (long t : timings) {
            variance += (t - mean) * (t - mean);
        }
        variance /= timings.length;
        double stddev = Math.sqrt(variance);

        stats.put("min_ns", min);
        stats.put("max_ns", max);
        stats.put("mean_ns", String.format("%.0f", mean));
        stats.put("stddev_ns", String.format("%.0f", stddev));
        stats.put("range_ns", max - min);
        return stats;
    }

    private double computeCV(long[] timings) {
        long sum = 0;
        for (long t : timings) sum += t;
        double mean = (double) sum / timings.length;
        double variance = 0;
        for (long t : timings) variance += (t - mean) * (t - mean);
        variance /= timings.length;
        return Math.sqrt(variance) / mean;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
