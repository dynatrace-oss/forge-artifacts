package com.vuln;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.Headers;
import io.undertow.util.HttpString;

import java.nio.ByteBuffer;
import java.util.Deque;

/**
 * CVE-2018-1067: Undertow HttpResponseConduit.writeString() compares chars at 16-bit level
 * against '\r' (0x000D) and '\n' (0x000A), then casts to byte (8-bit truncation).
 * Unicode chars like U+010D pass the char comparison but produce 0x0D byte (\r).
 *
 * This server reflects user-supplied values into response headers, enabling response splitting.
 */
public class VulnerableUndertowServer {

    public static void main(String[] args) {
        System.out.println("[VULN-APP] Starting CVE-2018-1067 Undertow Response Splitting Demo");
        System.out.println("[VULN-APP] Package: io.undertow:undertow-core:2.0.4.Final");
        System.out.println("[VULN-APP] Vulnerability: HttpResponseConduit.writeString() char vs byte mismatch");

        Undertow server = Undertow.builder()
            .addHttpListener(8080, "0.0.0.0")
            .setHandler(new RootHandler())
            .build();
        server.start();
        System.out.println("[VULN-APP] Server started on port 8080");
    }

    static class RootHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            String path = exchange.getRequestPath();

            if ("/api/health".equals(path)) {
                handleHealth(exchange);
            } else if ("/vulnerable/set-header".equals(path)) {
                handleSetHeader(exchange);
            } else if ("/vulnerable/redirect".equals(path)) {
                handleRedirect(exchange);
            } else if ("/vulnerable/custom-reason".equals(path)) {
                handleCustomReason(exchange);
            } else if ("/vulnerable/multi-header".equals(path)) {
                handleMultiHeader(exchange);
            } else {
                exchange.setStatusCode(404);
                exchange.getResponseSender().send("{\"error\":\"not found\"}");
            }
        }
    }

    static void handleHealth(HttpServerExchange exchange) {
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
        exchange.getResponseSender().send(
            "{\"status\":\"UP\"," +
            "\"application\":\"CVE-2018-1067 Undertow Response Splitting\"," +
            "\"package\":\"io.undertow:undertow-core:2.0.4.Final\"," +
            "\"vulnerability\":\"HttpResponseConduit.writeString char vs byte CRLF bypass\"}");
    }

    /**
     * Reflects user input into a response header value.
     * The vulnerable writeString() will pass through Unicode chars that truncate to CR/LF bytes.
     */
    static void handleSetHeader(HttpServerExchange exchange) {
        Deque<String> nameParam = exchange.getQueryParameters().get("name");
        Deque<String> valueParam = exchange.getQueryParameters().get("value");

        String headerName = (nameParam != null && !nameParam.isEmpty()) ? nameParam.getFirst() : "X-Custom";
        String headerValue = (valueParam != null && !valueParam.isEmpty()) ? valueParam.getFirst() : "default";

        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
        // This is where the vulnerability is triggered:
        // headerValue goes through HttpResponseConduit.writeString()
        exchange.getResponseHeaders().put(new HttpString(headerName), headerValue);
        exchange.getResponseSender().send("Header set: " + headerName + "=" + headerValue);
    }

    /**
     * Redirect endpoint - reflects user URL into Location header.
     * Classic vector for response splitting via Location header injection.
     */
    static void handleRedirect(HttpServerExchange exchange) {
        Deque<String> urlParam = exchange.getQueryParameters().get("url");
        String url = (urlParam != null && !urlParam.isEmpty()) ? urlParam.getFirst() : "/";

        exchange.setStatusCode(302);
        // Location header goes through vulnerable writeString()
        exchange.getResponseHeaders().put(Headers.LOCATION, url);
        exchange.getResponseSender().send("Redirecting to: " + url);
    }

    /**
     * Custom reason phrase - goes through writeString() on the status line.
     */
    static void handleCustomReason(HttpServerExchange exchange) {
        Deque<String> reasonParam = exchange.getQueryParameters().get("reason");
        String reason = (reasonParam != null && !reasonParam.isEmpty()) ? reasonParam.getFirst() : "OK";

        exchange.setStatusCode(200);
        exchange.setReasonPhrase(reason);
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
        exchange.getResponseSender().send("Reason phrase set to: " + reason);
    }

    /**
     * Sets multiple custom headers from user input.
     */
    static void handleMultiHeader(HttpServerExchange exchange) {
        Deque<String> headerParams = exchange.getQueryParameters().get("h");
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

        StringBuilder sb = new StringBuilder("Headers set:\n");
        if (headerParams != null) {
            int idx = 0;
            for (String h : headerParams) {
                String name = "X-User-" + idx;
                exchange.getResponseHeaders().put(new HttpString(name), h);
                sb.append(name).append(": ").append(h).append("\n");
                idx++;
            }
        }
        exchange.getResponseSender().send(sb.toString());
    }
}
