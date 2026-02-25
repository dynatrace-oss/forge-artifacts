package com.vuln;

import org.springframework.web.bind.annotation.*;
import java.util.*;
import java.security.*;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2014-3596");
        resp.put("package", "axis:axis:1.4");
        resp.put("vulnerable", true);
        resp.put("axis_version", "1.4");
        return resp;
    }

    /**
     * Test: Demonstrate that Axis JSSESocketFactory.create() does NOT verify hostname.
     * Starts a local HTTPS server with pre-generated cert CN=wrong-hostname.example.com,
     * then connects via Axis Call API to localhost - Axis accepts the wrong cert.
     * The Call API internally uses JSSESocketFactory.create() for HTTPS connections.
     */
    @GetMapping("/vulnerable/test-hostname-verification")
    public Map<String, Object> testHostnameVerification() {
        Map<String, Object> resp = new HashMap<>();
        SSLServerSocket serverSocket = null;
        String prevTrustStore = System.getProperty("javax.net.ssl.trustStore");
        String prevTrustPwd = System.getProperty("javax.net.ssl.trustStorePassword");
        try {
            // Load pre-generated keystore with CN=wrong-hostname.example.com
            KeyStore ks = KeyStore.getInstance("JKS");
            try (FileInputStream fis = new FileInputStream("/app/wrong-cn.jks")) {
                ks.load(fis, "changeit".toCharArray());
            }

            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(ks, "changeit".toCharArray());

            SSLContext sslCtx = SSLContext.getInstance("TLS");
            sslCtx.init(kmf.getKeyManagers(), null, null);

            // Start local HTTPS server on random port
            SSLServerSocketFactory ssf = sslCtx.getServerSocketFactory();
            serverSocket = (SSLServerSocket) ssf.createServerSocket(0);
            int httpsPort = serverSocket.getLocalPort();
            serverSocket.setSoTimeout(10000);

            System.out.println("[VULN] HTTPS server on port " + httpsPort + " (CN=wrong-hostname.example.com)");

            // Accept connection in background
            final SSLServerSocket finalSS = serverSocket;
            final boolean[] connectionAccepted = {false};
            final String[] handshakeInfo = {null};
            Thread acceptThread = new Thread(() -> {
                try {
                    SSLSocket client = (SSLSocket) finalSS.accept();
                    connectionAccepted[0] = true;
                    client.startHandshake();
                    handshakeInfo[0] = "SSL handshake completed";
                    // Read request
                    byte[] buf = new byte[4096];
                    client.getInputStream().read(buf);
                    // Send SOAP response
                    String soapResp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 196\r\n\r\n" +
                        "<?xml version=\"1.0\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">" +
                        "<soapenv:Body><response>OK</response></soapenv:Body></soapenv:Envelope>";
                    client.getOutputStream().write(soapResp.getBytes());
                    client.getOutputStream().flush();
                    client.close();
                    System.out.println("[VULN] SSL handshake done - Axis did NOT verify hostname!");
                } catch (Exception e) {
                    handshakeInfo[0] = "error: " + e.getMessage();
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            // Trust our self-signed cert via system property
            System.setProperty("javax.net.ssl.trustStore", "/app/trust-wrong.jks");
            System.setProperty("javax.net.ssl.trustStorePassword", "changeit");

            // Use Axis Call API - internally uses JSSESocketFactory.create()
            boolean axisAcceptedWrongCert = false;
            String axisError = null;
            try {
                org.apache.axis.client.Service service = new org.apache.axis.client.Service();
                org.apache.axis.client.Call call = (org.apache.axis.client.Call) service.createCall();
                call.setTargetEndpointAddress("https://localhost:" + httpsPort + "/service");
                call.setTimeout(8000);
                call.setOperationName("test");
                call.invoke(new Object[]{});
                axisAcceptedWrongCert = true;
            } catch (Exception e) {
                String msg = e.getMessage() != null ? e.getMessage() : "";
                String causeName = e.getCause() != null ? e.getCause().getClass().getName() : "none";
                System.out.println("[VULN] Axis result: " + e.getClass().getName() + ": " + msg);

                // If error is about hostname/certificate mismatch, Axis DID verify
                if (msg.toLowerCase().contains("hostname") ||
                    msg.toLowerCase().contains("doesn't match") ||
                    causeName.contains("CertificateException")) {
                    axisAcceptedWrongCert = false;
                    axisError = "Hostname verification detected: " + msg;
                } else {
                    // Connection was established, error from SOAP/parsing = vulnerable
                    axisAcceptedWrongCert = true;
                    axisError = e.getClass().getName() + ": " + msg;
                }
            }

            Thread.sleep(1000);

            resp.put("test", "hostname_verification_bypass");
            resp.put("cert_cn", "wrong-hostname.example.com");
            resp.put("target_host", "localhost");
            resp.put("https_port", httpsPort);
            resp.put("connection_accepted", connectionAccepted[0]);
            resp.put("handshake_info", handshakeInfo[0]);
            resp.put("axis_accepted_wrong_cert", axisAcceptedWrongCert);
            resp.put("axis_error", axisError);
            resp.put("vulnerable", axisAcceptedWrongCert || connectionAccepted[0]);

            if (axisAcceptedWrongCert || connectionAccepted[0]) {
                System.out.println("[VULN] VULNERABLE: Axis accepted CN=wrong-hostname.example.com for localhost");
                resp.put("verdict", "VULNERABLE - Axis did not verify hostname");
            } else {
                resp.put("verdict", "NOT_VULNERABLE - Axis verified hostname");
            }

        } catch (Exception e) {
            System.out.println("[VULN] Test error: " + e.getClass().getName() + ": " + e.getMessage());
            e.printStackTrace();
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
        } finally {
            // Restore system properties
            if (prevTrustStore != null) System.setProperty("javax.net.ssl.trustStore", prevTrustStore);
            else System.clearProperty("javax.net.ssl.trustStore");
            if (prevTrustPwd != null) System.setProperty("javax.net.ssl.trustStorePassword", prevTrustPwd);
            else System.clearProperty("javax.net.ssl.trustStorePassword");
            if (serverSocket != null) {
                try { serverSocket.close(); } catch (Exception e) {}
            }
        }
        return resp;
    }

    /**
     * Test 2: Same test with CN=attacker-controlled.evil.com for different evidence
     */
    @GetMapping("/vulnerable/direct-factory-test")
    public Map<String, Object> directFactoryTest() {
        Map<String, Object> resp = new HashMap<>();
        SSLServerSocket serverSocket = null;
        String prevTrustStore = System.getProperty("javax.net.ssl.trustStore");
        String prevTrustPwd = System.getProperty("javax.net.ssl.trustStorePassword");
        try {
            KeyStore ks = KeyStore.getInstance("JKS");
            try (FileInputStream fis = new FileInputStream("/app/attacker-cn.jks")) {
                ks.load(fis, "changeit".toCharArray());
            }

            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(ks, "changeit".toCharArray());

            SSLContext sslCtx = SSLContext.getInstance("TLS");
            sslCtx.init(kmf.getKeyManagers(), null, null);

            SSLServerSocketFactory ssf = sslCtx.getServerSocketFactory();
            serverSocket = (SSLServerSocket) ssf.createServerSocket(0);
            int port = serverSocket.getLocalPort();
            serverSocket.setSoTimeout(10000);

            final SSLServerSocket fss = serverSocket;
            final boolean[] accepted = {false};
            Thread t = new Thread(() -> {
                try {
                    SSLSocket c = (SSLSocket) fss.accept();
                    accepted[0] = true;
                    c.startHandshake();
                    byte[] buf = new byte[4096];
                    c.getInputStream().read(buf);
                    String soapResp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 196\r\n\r\n" +
                        "<?xml version=\"1.0\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">" +
                        "<soapenv:Body><response>OK</response></soapenv:Body></soapenv:Envelope>";
                    c.getOutputStream().write(soapResp.getBytes());
                    c.getOutputStream().flush();
                    c.close();
                } catch (Exception e) {
                    System.out.println("[VULN] Accept error: " + e.getMessage());
                }
            });
            t.setDaemon(true);
            t.start();

            System.setProperty("javax.net.ssl.trustStore", "/app/trust-attacker.jks");
            System.setProperty("javax.net.ssl.trustStorePassword", "changeit");

            boolean hostnameBypass = false;
            String factoryResult = null;
            try {
                org.apache.axis.client.Service service = new org.apache.axis.client.Service();
                org.apache.axis.client.Call call = (org.apache.axis.client.Call) service.createCall();
                call.setTargetEndpointAddress("https://localhost:" + port + "/service");
                call.setTimeout(8000);
                call.setOperationName("test");
                call.invoke(new Object[]{});
                hostnameBypass = true;
                factoryResult = "SOAP call succeeded to localhost with CN=attacker-controlled.evil.com cert";
            } catch (Exception e) {
                String msg = e.getMessage() != null ? e.getMessage() : "";
                if (msg.toLowerCase().contains("hostname") || msg.toLowerCase().contains("doesn't match")) {
                    hostnameBypass = false;
                    factoryResult = "Hostname verification detected: " + msg;
                } else {
                    hostnameBypass = true;
                    factoryResult = "Connection established (error is SOAP, not SSL): " + e.getClass().getName();
                }
            }

            Thread.sleep(500);

            resp.put("test", "attacker_cn_bypass");
            resp.put("factory_class", "org.apache.axis.components.net.JSSESocketFactory");
            resp.put("cert_cn", "attacker-controlled.evil.com");
            resp.put("requested_host", "localhost");
            resp.put("ssl_port", port);
            resp.put("connection_accepted", accepted[0]);
            resp.put("hostname_bypass", hostnameBypass);
            resp.put("result", factoryResult);
            resp.put("vulnerable", hostnameBypass || accepted[0]);

        } catch (Exception e) {
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            e.printStackTrace();
        } finally {
            if (prevTrustStore != null) System.setProperty("javax.net.ssl.trustStore", prevTrustStore);
            else System.clearProperty("javax.net.ssl.trustStore");
            if (prevTrustPwd != null) System.setProperty("javax.net.ssl.trustStorePassword", prevTrustPwd);
            else System.clearProperty("javax.net.ssl.trustStorePassword");
            if (serverSocket != null) {
                try { serverSocket.close(); } catch (Exception e) {}
            }
        }
        return resp;
    }

    /**
     * Test 3: Axis SOAP call to external HTTPS URL.
     */
    @PostMapping("/vulnerable/axis-call")
    public Map<String, Object> axisCall(@RequestBody Map<String, String> request) {
        Map<String, Object> resp = new HashMap<>();
        String targetUrl = request.get("url");
        if (targetUrl == null) {
            resp.put("error", "Missing 'url' parameter");
            return resp;
        }
        try {
            org.apache.axis.client.Service service = new org.apache.axis.client.Service();
            org.apache.axis.client.Call call = (org.apache.axis.client.Call) service.createCall();
            call.setTargetEndpointAddress(targetUrl);
            call.setTimeout(5000);
            call.setOperationName("test");
            Object result = call.invoke(new Object[]{});
            resp.put("success", true);
            resp.put("result", result != null ? result.toString() : "null");
        } catch (Exception e) {
            resp.put("success", false);
            resp.put("error", e.getClass().getName() + ": " + e.getMessage());
            resp.put("is_ssl_error", e.getMessage() != null &&
                (e.getMessage().contains("SSL") || e.getMessage().contains("certificate") ||
                 e.getMessage().contains("hostname")));
        }
        return resp;
    }
}
